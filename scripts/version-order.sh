#!/usr/bin/env bash

# Sourced by the publishing scripts. What can only name one version, such as
# "latest" or a tag without a version, must not move back when an older release
# is finished.

# Succeeds when the first version comes after the second one (semver.org,
# item 11). A leading v is accepted. Text that is not a version is never newer,
# and no version is newer than it.
version_is_newer() {
  node -e '
    const parse = (text) => {
      const match = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$/.exec(text);
      return match && { numbers: match.slice(1, 4).map(Number), pre: match[4]?.split(".") };
    };
    const comparePre = (a, b) => {
      for (let i = 0; i < Math.max(a.length, b.length); i++) {
        if (a[i] === b[i]) continue;
        if (a[i] === undefined) return -1;
        if (b[i] === undefined) return 1;
        const [x, y] = [a[i], b[i]].map((part) => (/^\d+$/.test(part) ? Number(part) : part));
        if (typeof x !== typeof y) return typeof x === "number" ? -1 : 1;
        return x < y ? -1 : 1;
      }
      return 0;
    };
    const compare = (a, b) => {
      for (let i = 0; i < 3; i++) {
        if (a.numbers[i] !== b.numbers[i]) return a.numbers[i] - b.numbers[i];
      }
      if (!a.pre || !b.pre) return (a.pre ? 0 : 1) - (b.pre ? 0 : 1);
      return comparePre(a.pre, b.pre);
    };
    const [a, b] = process.argv.slice(1).map(parse);
    process.exit(a && b && compare(a, b) > 0 ? 0 : 1);
  ' -- "$1" "$2"
}
