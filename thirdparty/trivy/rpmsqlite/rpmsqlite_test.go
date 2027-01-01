package rpmsqlite

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite" // writes the databases and reads them for comparison
)

// schema is the one rpm creates.
const schema = `CREATE TABLE IF NOT EXISTS 'Packages' (hnum INTEGER PRIMARY KEY AUTOINCREMENT,blob BLOB NOT NULL)`

// writeDatabase creates an rpm-like database with SQLite itself and returns its
// path and the blobs SQLite reads back.
func writeDatabase(t testing.TB, pageSize int, journal string, blobs int) (string, [][]byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rpmdb.sqlite")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	exec(fmt.Sprintf("PRAGMA page_size = %d", pageSize))
	exec("PRAGMA journal_mode = " + journal)
	// Enough tables and indexes to spread the schema over several pages.
	for i := range 20 {
		exec(fmt.Sprintf("CREATE TABLE 'Index%d' (key TEXT NOT NULL, hnum INTEGER NOT NULL, idx INTEGER NOT NULL)", i))
		exec(fmt.Sprintf("CREATE INDEX 'Index%d_key' ON 'Index%d' (key)", i, i))
	}
	exec(schema)
	rng := rand.New(rand.NewSource(int64(pageSize)))
	exec("BEGIN")
	for i := range blobs {
		// Sizes on both sides of every limit between a cell and overflow pages.
		size := i
		if i%7 == 0 {
			size = rng.Intn(5 * pageSize)
		}
		blob := make([]byte, size)
		rng.Read(blob)
		exec("INSERT INTO Packages (blob) VALUES (?)", blob)
	}
	exec("DELETE FROM Packages WHERE hnum % 5 = 0")
	exec("COMMIT")
	if journal == "wal" {
		exec("PRAGMA wal_checkpoint(TRUNCATE)")
	}

	rows, err := db.Query(Query)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var want [][]byte
	for rows.Next() {
		var blob []byte
		if err := rows.Scan(&blob); err != nil {
			t.Fatal(err)
		}
		want = append(want, blob)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return path, want
}

// readFile reads the blobs of a database file through the driver interface.
func readFile(t *testing.T, path string) ([][]byte, error) {
	t.Helper()
	c, err := Driver{}.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return readAll(c.(*conn))
}

// readBytes reads the blobs of a database in memory.
func readBytes(data []byte) ([][]byte, error) {
	db, err := newDatabase(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	return readAll(&conn{db: db})
}

func readAll(c *conn) ([][]byte, error) {
	rows, err := c.QueryContext(context.Background(), Query, nil)
	if err != nil {
		return nil, err
	}
	var blobs [][]byte
	dest := make([]driver.Value, 1)
	for {
		switch err := rows.Next(dest); {
		case err == io.EOF:
			return blobs, nil
		case err != nil:
			return blobs, err
		}
		blobs = append(blobs, dest[0].([]byte))
	}
}

func TestReadsWhatSQLiteReads(t *testing.T) {
	for _, pageSize := range []int{512, 1024, 4096, 65536} {
		for _, journal := range []string{"delete", "wal"} {
			t.Run(fmt.Sprintf("%d-%s", pageSize, journal), func(t *testing.T) {
				path, want := writeDatabase(t, pageSize, journal, 1500)
				got, err := readFile(t, path)
				if err != nil {
					t.Fatal(err)
				}
				if len(got) != len(want) {
					t.Fatalf("read %d blobs, SQLite reads %d", len(got), len(want))
				}
				for i := range want {
					if !bytes.Equal(got[i], want[i]) {
						t.Fatalf("blob %d differs from what SQLite reads", i)
					}
				}
			})
		}
	}
}

// Two scans can read one root filesystem at the same time. SQLite takes locks
// on a database in WAL mode and removes the log when it closes the file.
func TestReadsLockedDatabase(t *testing.T) {
	path, want := writeDatabase(t, 4096, "wal", 100)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, query := range []string{"PRAGMA locking_mode = EXCLUSIVE", "BEGIN EXCLUSIVE"} {
		if _, err := db.Exec(query); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	before, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}

	other, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if rows, err := other.Query(Query); err == nil {
		rows.Close()
		t.Fatal("SQLite reads the database, so it is not locked")
	}
	got, err := readFile(t, path)
	if err != nil || len(got) != len(want) {
		t.Errorf("read %d of %d blobs, error %v", len(got), len(want), err)
	}
	after, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(after) != len(before) {
		t.Errorf("the files beside the database changed from %v to %v, error %v", before, after, err)
	}
}

func TestEmptyTable(t *testing.T) {
	path, _ := writeDatabase(t, 4096, "delete", 0)
	if got, err := readFile(t, path); err != nil || len(got) != 0 {
		t.Fatalf("got %d blobs, error %v", len(got), err)
	}
}

func TestMissingTableAndOtherQueries(t *testing.T) {
	path, _ := writeDatabase(t, 4096, "delete", 1)
	c, err := Driver{}.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.(driver.QueryerContext).QueryContext(t.Context(), "SELECT 1", nil); !errors.Is(err, errUnsupported) {
		t.Errorf("another query: %v", err)
	}
	if _, _, err := c.(*conn).db.findColumn("Nothing", "blob"); err == nil {
		t.Error("expected an error for a missing table")
	}
	if _, _, err := c.(*conn).db.findColumn("packages", "nothing"); err == nil {
		t.Error("expected an error for a missing column")
	}
}

// TestDamagedDatabases checks that a damaged file ends in an error or in fewer
// or other rows, never in a panic or an endless walk.
func TestDamagedDatabases(t *testing.T) {
	path, _ := writeDatabase(t, 512, "delete", 300)
	valid, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	read := func(data []byte) {
		t.Helper()
		blobs, _ := readBytes(data)
		total := 0
		for _, blob := range blobs {
			total += len(blob)
		}
		if total > len(data) {
			t.Fatalf("read %d bytes of records from a file of %d", total, len(data))
		}
	}
	rng := rand.New(rand.NewSource(1))
	for range 300 {
		read(valid[:rng.Intn(len(valid))])
	}
	for range 3000 {
		data := bytes.Clone(valid)
		for range 1 + rng.Intn(20) {
			// Headers and cell offsets are at the start of a page.
			page := rng.Intn(len(data) / 512)
			data[page*512+rng.Intn(1+rng.Intn(512))] = byte(rng.Intn(256))
		}
		read(data)
	}
}

// FuzzRead starts from a small valid database.
func FuzzRead(f *testing.F) {
	path, _ := writeDatabase(f, 512, "delete", 40)
	valid, err := os.ReadFile(path)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = readBytes(data)
	})
}
