// Package rpmsqlite is a read-only database/sql driver for the one query that
// github.com/knqyf263/go-rpmdb runs on an rpmdb.sqlite file. It takes the place
// of modernc.org/sqlite, a complete SQLite engine that made up a quarter of the
// binary.
//
// It walks the b-tree of the Packages table as the file format documentation
// describes it (https://www.sqlite.org/fileformat2.html). The scanned image
// controls the file, so every offset and size is checked before use.
//
// A write-ahead log next to the file is not read. Trivy's rpm analyzer, which
// decides which packages are reported, copies the database alone to a temporary
// directory, so it never sees the log either.
package rpmsqlite

import (
	"context"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// Query is the only statement the driver accepts.
const Query = "SELECT blob FROM Packages"

const (
	magic      = "SQLite format 3\x00"
	headerSize = 100

	interiorTablePage = 0x05
	leafTablePage     = 0x0d

	// maxRecord is the largest record that SQLite reads by default.
	maxRecord = 1_000_000_000
)

var (
	errCorrupt     = errors.New("rpmsqlite: malformed database")
	errUnsupported = errors.New("rpmsqlite: only the query " + Query + " is supported")
)

// Driver opens rpm databases. The name given to sql.Open is a file path.
type Driver struct{}

func (Driver) Open(path string) (driver.Conn, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	db, err := newDatabase(f, info.Size())
	if err != nil {
		f.Close()
		return nil, err
	}
	return &conn{file: f, db: db}, nil
}

type conn struct {
	file *os.File
	db   *database
}

var _ driver.QueryerContext = (*conn)(nil)

func (c *conn) Prepare(string) (driver.Stmt, error) { return nil, errUnsupported }
func (c *conn) Begin() (driver.Tx, error)           { return nil, errUnsupported }
func (c *conn) Close() error                        { return c.file.Close() }

func (c *conn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if query != Query || len(args) > 0 {
		return nil, errUnsupported
	}
	root, column, err := c.db.findColumn("Packages", "blob")
	if err != nil {
		return nil, err
	}
	table, err := c.db.openTable(root)
	if err != nil {
		return nil, err
	}
	return &rows{table: table, column: column}, nil
}

type rows struct {
	table  *cursor
	column int
}

func (r *rows) Columns() []string { return []string{"blob"} }
func (r *rows) Close() error      { return nil }

func (r *rows) Next(dest []driver.Value) error {
	record, err := r.table.next()
	if err != nil {
		return err
	}
	value, err := column(record, r.column)
	if err != nil {
		return err
	}
	dest[0] = value.data
	return nil
}

// database reads the pages of a database file.
type database struct {
	r        io.ReaderAt
	size     int64
	pageSize int64
	// usable is the page size without the reserved bytes at the page end.
	usable int64
}

func newDatabase(r io.ReaderAt, size int64) (*database, error) {
	header := make([]byte, headerSize)
	if _, err := r.ReadAt(header, 0); err != nil || string(header[:16]) != magic {
		return nil, errCorrupt
	}
	pageSize := int64(binary.BigEndian.Uint16(header[16:]))
	if pageSize == 1 {
		pageSize = 65536
	}
	usable := pageSize - int64(header[20])
	// The format requires a power of two from 512 and 480 usable bytes.
	if pageSize < 512 || pageSize&(pageSize-1) != 0 || usable < 480 {
		return nil, errCorrupt
	}
	return &database{r: r, size: size, pageSize: pageSize, usable: usable}, nil
}

// page returns the usable bytes of a page. Page numbers start at 1.
func (db *database) page(number uint32) ([]byte, error) {
	offset := (int64(number) - 1) * db.pageSize
	if number == 0 || offset+db.pageSize > db.size {
		return nil, errCorrupt
	}
	data := make([]byte, db.usable)
	if _, err := db.r.ReadAt(data, offset); err != nil {
		return nil, fmt.Errorf("rpmsqlite: page %d: %w", number, err)
	}
	return data, nil
}

// findColumn looks a table up in the schema, which is itself a table with its
// root at page 1, and returns the table's root page and the column's position.
func (db *database) findColumn(table, name string) (root uint32, position int, err error) {
	schema, err := db.openTable(1)
	if err != nil {
		return 0, 0, err
	}
	for {
		record, err := schema.next()
		if err == io.EOF {
			return 0, 0, fmt.Errorf("rpmsqlite: no such table: %s", table)
		} else if err != nil {
			return 0, 0, err
		}
		// The columns are type, name, tbl_name, rootpage and sql.
		var values [5]value
		for i := range values {
			if values[i], err = column(record, i); err != nil {
				return 0, 0, err
			}
		}
		if string(values[0].data) != "table" || !strings.EqualFold(string(values[1].data), table) {
			continue
		}
		position, err := columnPosition(string(values[4].data), name)
		return uint32(values[3].integer), position, err
	}
}

// columnPosition finds a column in a CREATE TABLE statement such as the one rpm
// writes: CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob
// BLOB NOT NULL).
func columnPosition(statement, name string) (int, error) {
	_, columns, _ := strings.Cut(statement, "(")
	for i, definition := range strings.Split(columns, ",") {
		fields := strings.Fields(definition)
		if len(fields) > 0 && strings.EqualFold(strings.Trim(fields[0], "'\"`[]"), name) {
			return i, nil
		}
	}
	return 0, fmt.Errorf("rpmsqlite: no such column: %s", name)
}

// cursor returns the records of a table in rowid order.
type cursor struct {
	db *database
	// stack holds the pages from the root to the current leaf.
	stack []*node
	// seen has every page of the b-tree that was read: in a valid tree, no page
	// has two parents.
	seen map[uint32]bool
	// budget is the number of record bytes left to read. The records of a valid
	// table share no bytes, so together they are not larger than the file.
	budget int64
}

// node is a b-tree page and the position of the next cell to read from it.
type node struct {
	page     []byte
	interior bool
	cells    []byte // two-byte cell offsets
	// right is the last child of an interior page, 0 once it is visited.
	right uint32
}

func (db *database) openTable(root uint32) (*cursor, error) {
	c := &cursor{db: db, seen: map[uint32]bool{}, budget: db.size}
	return c, c.push(root)
}

func (c *cursor) push(number uint32) error {
	if c.seen[number] {
		return errCorrupt
	}
	c.seen[number] = true
	page, err := c.db.page(number)
	if err != nil {
		return err
	}
	header := page
	if number == 1 {
		header = page[headerSize:] // The database header comes first.
	}
	n := &node{page: page}
	cells := header[8:]
	switch header[0] {
	case interiorTablePage:
		n.interior = true
		n.right = binary.BigEndian.Uint32(header[8:])
		cells = header[12:]
	case leafTablePage:
	default:
		return errCorrupt
	}
	count := 2 * int(binary.BigEndian.Uint16(header[3:]))
	if count > len(cells) {
		return errCorrupt
	}
	n.cells = cells[:count]
	c.stack = append(c.stack, n)
	return nil
}

// next returns the next record, or io.EOF after the last one.
func (c *cursor) next() ([]byte, error) {
	for len(c.stack) > 0 {
		top := c.stack[len(c.stack)-1]
		if len(top.cells) == 0 {
			if right := top.right; right != 0 {
				top.right = 0
				if err := c.push(right); err != nil {
					return nil, err
				}
				continue
			}
			c.stack = c.stack[:len(c.stack)-1]
			continue
		}
		offset := int(binary.BigEndian.Uint16(top.cells))
		top.cells = top.cells[2:]
		if offset+4 > len(top.page) {
			return nil, errCorrupt
		}
		cell := top.page[offset:]
		if !top.interior {
			return c.record(cell)
		}
		if err := c.push(binary.BigEndian.Uint32(cell)); err != nil {
			return nil, err
		}
	}
	return nil, io.EOF
}

// record reads the payload of a leaf cell, which continues on a chain of
// overflow pages when it does not fit in the cell.
func (c *cursor) record(cell []byte) ([]byte, error) {
	unsigned, cell, ok := varint(cell)
	if !ok || unsigned > uint64(min(c.budget, maxRecord)) {
		return nil, errCorrupt
	}
	size := int64(unsigned)
	c.budget -= size
	if _, cell, ok = varint(cell); !ok { // the rowid
		return nil, errCorrupt
	}

	local := size
	if most := c.db.usable - 35; size > most {
		least := (c.db.usable-12)*32/255 - 23
		local = least + (size-least)%(c.db.usable-4)
		if local > most {
			local = least
		}
	}
	if local > int64(len(cell)) {
		return nil, errCorrupt
	}
	payload := make([]byte, 0, size)
	payload = append(payload, cell[:local]...)
	if local == size {
		return payload, nil
	}

	cell = cell[local:]
	if len(cell) < 4 {
		return nil, errCorrupt
	}
	next := binary.BigEndian.Uint32(cell)
	for int64(len(payload)) < size {
		page, err := c.db.page(next)
		if err != nil {
			return nil, err
		}
		next = binary.BigEndian.Uint32(page)
		rest := size - int64(len(payload))
		payload = append(payload, page[4:min(int64(len(page)), 4+rest)]...)
	}
	return payload, nil
}

// value is a column value: the bytes of a text or blob, or an integer.
type value struct {
	data    []byte
	integer int64
}

// column returns one value of a record. The record starts with a header that
// lists the type of every value; the values follow in the same order.
func column(record []byte, position int) (value, error) {
	headerSize, types, ok := varint(record)
	if !ok || headerSize > uint64(len(record)) || headerSize < uint64(len(record)-len(types)) {
		return value{}, errCorrupt
	}
	body := record[headerSize:]
	types = types[:len(types)-len(body)]
	for ; ; position-- {
		var kind uint64
		if kind, types, ok = varint(types); !ok {
			return value{}, errCorrupt
		}
		size := valueSize(kind)
		if size > uint64(len(body)) {
			return value{}, errCorrupt
		}
		if position == 0 {
			v := value{data: body[:size]}
			if kind <= 6 {
				for _, b := range v.data {
					v.integer = v.integer<<8 | int64(b)
				}
			} else if kind == 9 {
				v.integer = 1
			}
			return v, nil
		}
		body = body[size:]
	}
}

// valueSize is the number of bytes a value of the given type takes.
func valueSize(kind uint64) uint64 {
	switch {
	case kind >= 12:
		return (kind - 12) / 2
	case kind <= 4:
		return kind
	case kind == 5:
		return 6
	case kind <= 7:
		return 8
	default: // the constants 0 and 1, and two reserved types
		return 0
	}
}

// varint decodes the big-endian variable-length integers of SQLite: seven bits
// in each of the first eight bytes and all eight bits in the ninth.
func varint(b []byte) (v uint64, rest []byte, ok bool) {
	for i, c := range b {
		if i == 8 {
			return v<<8 | uint64(c), b[i+1:], true
		}
		v = v<<7 | uint64(c&0x7f)
		if c&0x80 == 0 {
			return v, b[i+1:], true
		}
	}
	return 0, nil, false
}
