package main

import (
	"bytes"
	"database/sql"
	"fmt"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	rpmdb "github.com/knqyf263/go-rpmdb/pkg"
)

// rpmSchema is the table that rpm creates.
const rpmSchema = `CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY AUTOINCREMENT,blob BLOB NOT NULL)`

const sqliteDB = "var/lib/rpm/rpmdb.sqlite"

func openSQLite(t *testing.T, path string, statements ...string) *sql.DB {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	for _, statement := range statements {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	return db
}

func insertPackages(t *testing.T, db *sql.DB, names ...string) {
	t.Helper()
	for _, name := range names {
		if _, err := db.Exec("INSERT INTO Packages (blob) VALUES (?)", rpmHeader(testRPM(name))); err != nil {
			t.Fatal(err)
		}
	}
}

func testNames(count int) []string {
	names := make([]string, count)
	for i := range names {
		names[i] = fmt.Sprintf("p%03d%s", i, strings.Repeat("x", i%7*100))
	}
	return names
}

// sqliteBlobs reads a copy of the database, and its log, with SQLite itself.
func sqliteBlobs(t *testing.T, path string) ([][]byte, error) {
	t.Helper()
	dbCopy := filepath.Join(t.TempDir(), "copy")
	for _, suffix := range []string{"", "-wal"} {
		if data, err := os.ReadFile(path + suffix); err == nil {
			if err := os.WriteFile(dbCopy+suffix, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	rows, err := openSQLite(t, dbCopy).Query("SELECT blob FROM Packages")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var blobs [][]byte
	for rows.Next() {
		var blob []byte
		if err := rows.Scan(&blob); err != nil {
			return blobs, err
		}
		blobs = append(blobs, blob)
	}
	return blobs, rows.Err()
}

// assertReadsWhatSQLiteReads checks that every whole package that SQLite finds is
// listed, and that there is an error when SQLite cannot read everything.
func assertReadsWhatSQLiteReads(t *testing.T, rootfs string, written []string) int {
	t.Helper()
	blobs, sqliteErr := sqliteBlobs(t, filepath.Join(rootfs, filepath.FromSlash(sqliteDB)))
	packages, err := readRPMDatabase(rootfs, sqliteDB)
	listed := make(map[string]bool)
	for _, pkg := range packages {
		listed[pkg.Name] = true
	}
	headers := make(map[string]string)
	for _, name := range written {
		headers[string(rpmHeader(testRPM(name)))] = name
	}
	damaged := 0
	for _, blob := range blobs {
		name, whole := headers[string(blob)]
		if !whole {
			damaged++
		} else if !listed[name] {
			t.Errorf("SQLite reads %.10s, which is not listed: %v", name, err)
		}
	}
	if sqliteErr != nil && err == nil {
		t.Errorf("no error, SQLite says %v", sqliteErr)
	}
	if sqliteErr == nil && damaged == 0 && err != nil {
		t.Errorf("SQLite reads everything, unexpected error: %v", err)
	}
	return len(blobs)
}

func TestReadsWhatSQLiteReads(t *testing.T) {
	names := testNames(200)
	for _, pageSize := range []int{512, 4096, 65536} {
		for _, encoding := range []string{"UTF-8", "UTF-16le", "UTF-16be"} {
			for _, journal := range []string{"delete", "wal"} {
				t.Run(fmt.Sprint(pageSize, encoding, journal), func(t *testing.T) {
					rootfs := t.TempDir()
					// The log keeps the changes as long as the database is open.
					db := openSQLite(t, filepath.Join(rootfs, filepath.FromSlash(sqliteDB)),
						fmt.Sprintf("PRAGMA page_size = %d", pageSize), fmt.Sprintf("PRAGMA encoding = '%s'", encoding),
						"PRAGMA journal_mode = "+journal, "PRAGMA wal_autocheckpoint = 0", rpmSchema)
					insertPackages(t, db, names...)
					if got := assertReadsWhatSQLiteReads(t, rootfs, names); got != len(names) {
						t.Errorf("SQLite reads %d packages", got)
					}
				})
			}
		}
	}
}

func TestReadsDamagedDatabasesAsSQLiteDoes(t *testing.T) {
	requirePatchedReaders(t)
	const pageSize = 4096
	names := testNames(200)
	rootfs := t.TempDir()
	hostPath := filepath.Join(rootfs, filepath.FromSlash(sqliteDB))
	db := openSQLite(t, hostPath, rpmSchema)
	insertPackages(t, db, names...)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	sound, err := os.ReadFile(hostPath)
	if err != nil {
		t.Fatal(err)
	}
	read := func(data []byte) int {
		if err := os.WriteFile(hostPath, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return assertReadsWhatSQLiteReads(t, rootfs, names)
	}

	// SQLite ignores the high bits of a cell pointer.
	leaf := 0
	for page := pageSize; page < len(sound) && leaf == 0; page += pageSize {
		if sound[page] == 13 && bytes.Contains(sound[page:page+pageSize], []byte("/opt/")) {
			leaf = page
		}
	}
	masked := bytes.Clone(sound)
	masked[leaf+8] |= 0xf0
	if got := read(masked); got != len(names) {
		t.Errorf("SQLite reads %d packages behind a pointer with high bits", got)
	}

	rng := rand.New(rand.NewSource(1))
	partial := 0
	for range 400 {
		data := bytes.Clone(sound)
		for range 1 + rng.Intn(3) {
			// The start of a page has most of the structure.
			offset := rng.Intn(len(data)/pageSize)*pageSize + rng.Intn(64)
			if rng.Intn(2) == 0 {
				offset = rng.Intn(len(data))
			}
			data[offset] ^= byte(1 + rng.Intn(255))
		}
		if got := read(data); got > 0 && got < len(names) {
			partial++
		}
	}
	if partial == 0 {
		t.Error("no damaged database was read in part")
	}
}

func TestPartOfADatabaseGivesItsPackagesAndAWarning(t *testing.T) {
	requirePatchedReaders(t)
	names := testNames(200)
	rootfs := t.TempDir()
	writeFile(t, rootfs, "etc/fedora-release", "Fedora release 43 (Forty Three)\n", 0o644)
	hostPath := filepath.Join(rootfs, filepath.FromSlash(sqliteDB))
	db := openSQLite(t, hostPath, rpmSchema)
	insertPackages(t, db, names...)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(hostPath)
	if err != nil {
		t.Fatal(err)
	}
	data[bytes.Index(data, []byte("p101xxx"))/4096*4096] = 0xff // no valid page type
	writeFile(t, rootfs, sqliteDB, string(data), 0o644)
	bom, warnings := scanWithWarnings(t, rootfs)
	if got := len(packageNames(bom)); got == 0 || got == len(names) {
		t.Errorf("%d packages are listed", got)
	}
	if strings.Count(warnings, "\n") != 1 || !strings.HasPrefix(warnings, "cdxgen-warning: package-database-incomplete ") ||
		!strings.Contains(warnings, sqliteDB) {
		t.Errorf("unexpected warnings: %q", warnings)
	}
}

// treeState describes every file below a directory.
func treeState(t *testing.T, root string) string {
	t.Helper()
	var state strings.Builder
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		fmt.Fprintln(&state, path, info.Mode(), info.ModTime().UnixNano())
		if entry.Type().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			fmt.Fprintf(&state, "%x\n", data)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return state.String()
}

// Photon ships its database in WAL mode. The log is read, another process can
// hold the lock, and nothing is written into the scanned directory.
func TestScanLeavesALockedDatabaseAlone(t *testing.T) {
	requirePatchedReaders(t)
	rootfs := t.TempDir()
	writeFile(t, rootfs, "etc/fedora-release", "Fedora release 43 (Forty Three)\n", 0o644)
	hostPath := filepath.Join(rootfs, filepath.FromSlash(sqliteDB))
	db := openSQLite(t, hostPath, "PRAGMA journal_mode = WAL", "PRAGMA wal_autocheckpoint = 0", rpmSchema)
	insertPackages(t, db, "checkpointed")
	if _, err := db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatal(err)
	}
	insertPackages(t, db, "logged")
	if _, err := db.Exec("BEGIN EXCLUSIVE"); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		dir := filepath.Dir(hostPath)
		if err := os.Chmod(dir, 0o555); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(dir, 0o755)
	}
	before := treeState(t, rootfs)
	bom, warnings := scanWithWarnings(t, rootfs)
	if names := packageNames(bom); !slices.Contains(names, "checkpointed") || !slices.Contains(names, "logged") || warnings != "" {
		t.Errorf("packages %q, warnings %q", names, warnings)
	}
	if treeState(t, rootfs) != before {
		t.Error("the scan changed the scanned directory")
	}
}

func TestWriteAheadLogIsNotALink(t *testing.T) {
	requirePatchedReaders(t)
	host := filepath.Join(t.TempDir(), "host.sqlite")
	db := openSQLite(t, host, "PRAGMA journal_mode = WAL", "PRAGMA wal_autocheckpoint = 0", rpmSchema)
	insertPackages(t, db, "kept")
	if _, err := db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatal(err)
	}
	insertPackages(t, db, "host")

	rootfs := t.TempDir()
	writeFile(t, rootfs, "etc/fedora-release", "Fedora release 43 (Forty Three)\n", 0o644)
	data, err := os.ReadFile(host)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, rootfs, sqliteDB, string(data), 0o644)
	symlink(t, host+"-wal", filepath.Join(rootfs, filepath.FromSlash(sqliteDB))+"-wal")
	bom, warnings := scanWithWarnings(t, rootfs)
	if names := packageNames(bom); !slices.Equal(names, []string{"kept"}) {
		t.Errorf("unexpected packages: %q", names)
	}
	if !strings.Contains(warnings, "package-database-incomplete") || !strings.Contains(warnings, "write-ahead log") {
		t.Errorf("unexpected warnings: %q", warnings)
	}
}

// The schema is a part of the database, so the image decides what Packages is.
func TestPackagesHasToBeATable(t *testing.T) {
	requirePatchedReaders(t)
	for name, statement := range map[string]string{
		"endless view": `CREATE VIEW Packages AS WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n) SELECT i AS hnum, x'00' AS blob FROM n`,
		"computed blob": `CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB AS (zeroblob(900000000)));
			INSERT INTO Packages VALUES (1), (2)`,
	} {
		t.Run(name, func(t *testing.T) {
			rootfs := t.TempDir()
			if err := openSQLite(t, filepath.Join(rootfs, filepath.FromSlash(sqliteDB)), statement).Close(); err != nil {
				t.Fatal(err)
			}
			if packages, err := readRPMDatabase(rootfs, sqliteDB); err == nil || len(packages) != 0 {
				t.Errorf("%d packages, error %v", len(packages), err)
			}
		})
	}
}

func TestDatabaseCopiesAreLimited(t *testing.T) {
	rootfs := t.TempDir()
	writeFile(t, rootfs, "file", "12345", 0o644)
	target := filepath.Join(t.TempDir(), "copy")
	if err := copyRegularFile(rootfs, "file", target, 5); err != nil {
		t.Error(err)
	}
	if err := copyRegularFile(rootfs, "file", target, 4); err == nil {
		t.Error("a file over the limit is copied")
	}
}

// Every entry named the same strings, so that the time was the product of both.
func TestOverlappingHeaderEntriesAreRejected(t *testing.T) {
	requirePatchedReaders(t)
	overlapping := rpmHeader(testRPM("bad"))
	copy(overlapping[8+16+8:8+16+12], overlapping[8+8:8+12]) // the second entry gets the offset of the first
	rootfs := t.TempDir()
	db := openSQLite(t, filepath.Join(rootfs, filepath.FromSlash(sqliteDB)), rpmSchema)
	insertPackages(t, db, "first")
	if _, err := db.Exec("INSERT INTO Packages (blob) VALUES (?)", overlapping); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	packages, err := readRPMDatabase(rootfs, sqliteDB)
	if !slices.EqualFunc(packages, []string{"first"}, func(pkg *rpmdb.PackageInfo, name string) bool { return pkg.Name == name }) {
		t.Errorf("unexpected packages: %v", packages)
	}
	if err == nil || !strings.Contains(err.Error(), "invalid offset info") {
		t.Errorf("unexpected error: %v", err)
	}
}
