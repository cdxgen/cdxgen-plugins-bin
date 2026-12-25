//! What the path in a CodeView record says about an EDK II module. A build
//! writes its output to
//! `.../Build/<platform>/<target>_<toolchain>/<arch>/<module directory>/<module>/DEBUG/<module>.dll`.

/// The parts of a debug path. Only the module is always present.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Module {
    pub name: String,
    /// The source tree and release, such as `edk2-2024.02`, when a directory
    /// of the path names one.
    pub release: Option<String>,
    pub platform: Option<String>,
    /// Build target and toolchain, such as `RELEASE_GCC5`.
    pub target: Option<String>,
    pub architecture: Option<String>,
    /// The package, such as `NetworkPkg`.
    pub package: Option<String>,
    /// Directory of the .inf file within the source tree.
    pub directory: Option<String>,
}

const TARGETS: [&str; 3] = ["DEBUG_", "RELEASE_", "NOOPT_"];
const ARCHITECTURES: [&str; 7] = [
    "IA32",
    "X64",
    "AARCH64",
    "ARM",
    "RISCV64",
    "LOONGARCH64",
    "EBC",
];

/// Reads a path, or returns nothing when it has no usable file name.
pub fn parse(path: &str) -> Option<Module> {
    let parts: Vec<&str> = path
        .split(['/', '\\'])
        .filter(|part| !part.is_empty())
        .collect();
    let (file, directories) = parts.split_last()?;
    let name = file.rsplit_once('.').map_or(*file, |(stem, _)| stem);
    if name.is_empty() {
        return None;
    }
    let mut module = Module {
        name: name.to_owned(),
        release: directories
            .iter()
            .find(|part| is_release(part))
            .map(|part| (*part).to_owned()),
        ..Module::default()
    };
    let target = directories
        .iter()
        .position(|part| TARGETS.iter().any(|t| part.starts_with(t)));
    let Some(target) = target else {
        return Some(module);
    };
    module.target = directories.get(target).map(|part| (*part).to_owned());
    module.platform = target
        .checked_sub(1)
        .and_then(|at| directories.get(at))
        .filter(|part| !part.eq_ignore_ascii_case("Build"))
        .map(|part| (*part).to_owned());
    let mut rest = directories.get(target + 1..).unwrap_or_default();
    if let Some((first, others)) = rest.split_first()
        && ARCHITECTURES.iter().any(|a| first.eq_ignore_ascii_case(a))
    {
        module.architecture = Some((*first).to_owned());
        rest = others;
    }
    // What follows the module directory is `<module>/DEBUG` or `OUTPUT`.
    if let Some((last, others)) = rest.split_last()
        && (*last == "DEBUG" || *last == "OUTPUT")
        && let Some((_, directory)) = others.split_last()
        && !directory.is_empty()
    {
        module.package = directory
            .iter()
            .find(|part| part.ends_with("Pkg"))
            .map(|part| (*part).to_owned());
        module.directory = Some(directory.join("/"));
    }
    Some(module)
}

/// `edk2-2024.02`, `edk2-stable202402` and names of the same shape.
fn is_release(part: &str) -> bool {
    let Some(rest) = part.strip_prefix("edk2-") else {
        return false;
    };
    let rest = rest.strip_prefix("stable").unwrap_or(rest);
    rest.len() >= 6
        && rest.starts_with("20")
        && rest
            .chars()
            .all(|c| c.is_ascii_digit() || c == '.' || c == '-')
}
