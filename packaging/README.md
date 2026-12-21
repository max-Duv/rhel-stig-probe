# Building Packages

`rhel-stig-probe` has zero runtime dependencies beyond Python 3.8+.
These packaging specs produce `noarch` / `all` packages suitable for
air-gapped RHEL 8/9 and Debian/Ubuntu systems.

## RPM (RHEL 8/9, CentOS Stream, Fedora)

### Prerequisites

```bash
sudo dnf install -y rpm-build python3-devel python3-setuptools
```

### Build

```bash
# From the repository root:
VERSION=1.2.0

# Create the source tarball
git archive --format=tar.gz --prefix=rhel-stig-probe-${VERSION}/ \
    -o ~/rpmbuild/SOURCES/rhel-stig-probe-${VERSION}.tar.gz HEAD

# Build the RPM
rpmbuild -ba packaging/rhel-stig-probe.spec
```

The built RPM will be at:
```
~/rpmbuild/RPMS/noarch/rhel-stig-probe-${VERSION}-1.*.noarch.rpm
```

### Install

```bash
sudo rpm -ivh ~/rpmbuild/RPMS/noarch/rhel-stig-probe-1.2.0-1.*.noarch.rpm
```

## DEB (Debian, Ubuntu)

### Prerequisites

```bash
sudo apt-get install -y debhelper dh-python python3-all python3-setuptools
```

### Build

```bash
# From the repository root:

# Copy debian/ directory into place (dpkg-buildpackage expects it at the root)
cp -r packaging/debian .

# Build the package
dpkg-buildpackage -us -uc -b
```

The built `.deb` will be one directory above the repo:
```
../rhel-stig-probe_1.2.0-1_all.deb
```

### Install

```bash
sudo dpkg -i ../rhel-stig-probe_1.2.0-1_all.deb
```

## What Gets Installed

| Path | Description |
|------|-------------|
| `/usr/bin/rhel-stig-probe` | CLI entry point |
| `/usr/lib/python3/dist-packages/rhel_stig_probe/` | Python package |
| `/usr/share/man/man1/rhel-stig-probe.1` | Man page |
| `/usr/share/bash-completion/completions/rhel-stig-probe` | Bash completion |
| `/usr/share/zsh/site-functions/_rhel-stig-probe` (RPM) | Zsh completion |
| `/usr/share/zsh/vendor-completions/_rhel-stig-probe` (DEB) | Zsh completion |
| `/etc/stig-probe/stig-probe.conf.sample` | Sample config |

## Air-Gapped Install

For hosts without package managers or build tools, copy the repository
directory and run directly:

```bash
scp -r rhel-stig-probe/ root@target:/opt/rhel-stig-probe/
ssh root@target 'python3 -m rhel_stig_probe scan --run-oscap --out-dir ./stig_out'
```
