%global pypi_name rhel-stig-probe
%global module_name rhel_stig_probe

Name:           %{pypi_name}
Version:        1.2.0
Release:        1%{?dist}
Summary:        Air-gapped RHEL 8/9+ DISA STIG validator with active runtime probing

License:        MIT
URL:            https://github.com/max-Duv/rhel-stig-probe
Source0:        %{pypi_name}-%{version}.tar.gz

BuildArch:      noarch
BuildRequires:  python3-devel >= 3.8
BuildRequires:  python3-setuptools >= 64

Requires:       python3 >= 3.8

%description
Zero-dependency Python 3 RHEL 8/9+ DISA STIG validator that combines
OpenSCAP/XCCDF scan ingestion with active runtime probes to catch
config-vs-runtime drift across CAT I, CAT II, and CAT III controls.

Covers 17 probe domains, produces 15 output formats (JSON, CSV, CKL,
CKLB, OHDF, OSCAL AR, OSCAL POA&M, SARIF, XCCDF Results, JSON Lines,
CEF, Syslog, Shell, Ansible, HTML), and maps findings to NIST 800-53
Rev 5, 800-53B baselines, and 800-171 Rev 2 requirements.

%prep
%autosetup -n %{pypi_name}-%{version}

%build
%py3_build

%install
%py3_install

# Man page
install -Dpm 0644 docs/rhel-stig-probe.1 \
    %{buildroot}%{_mandir}/man1/rhel-stig-probe.1

# Bash completion
install -Dpm 0644 completions/rhel-stig-probe.bash \
    %{buildroot}%{_datadir}/bash-completion/completions/rhel-stig-probe

# Zsh completion
install -Dpm 0644 completions/rhel-stig-probe.zsh \
    %{buildroot}%{_datadir}/zsh/site-functions/_rhel-stig-probe

# Sample config
install -Dpm 0644 packaging/stig-probe.conf.sample \
    %{buildroot}%{_sysconfdir}/stig-probe/stig-probe.conf.sample

%check
%{python3} -m unittest discover -s tests -v

%files
%license LICENSE
%doc README.md CHANGELOG.md
%{python3_sitelib}/%{module_name}/
%{python3_sitelib}/%{pypi_name}-*.egg-info/
%{_bindir}/rhel-stig-probe
%{_mandir}/man1/rhel-stig-probe.1*
%{_datadir}/bash-completion/completions/rhel-stig-probe
%{_datadir}/zsh/site-functions/_rhel-stig-probe
%config(noreplace) %{_sysconfdir}/stig-probe/stig-probe.conf.sample
