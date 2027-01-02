package rpm

// The analyzer of .rpm files, which links an rpm file reader, OpenPGP and
// several decompressors, is left out. Upstream only enables it when
// TRIVY_EXPERIMENTAL_RPM_ARCHIVE is set, which the wrapper rejects.
