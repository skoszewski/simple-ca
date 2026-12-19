# The programs are static Go executables without sources in the package, so they give no debuginfo.
%global debug_package %{nil}

Name:           simple-ca
Version:        %{rpm_version}
Release:        %{rpm_release}%{?dist}
Summary:        Small certificate authority with an HTTP server, ACME and a signing API
License:        MIT
URL:            https://github.com/skoszewski/simple-ca
BuildRequires:  systemd-rpm-macros

%description
simple-ca keeps a root CA and its issuing CAs in a directory, issues and
revokes certificates and publishes CRLs. Its serve command publishes the CA
certificates and CRLs over HTTP, with an ACME server, a signing API for
tokens, and pages for tokens, certificates and the audit log.

The package installs simple-ca, the signing API clients request-cert,
token-setup and request-token, simple-ca-wif, which sets up Google workload
identity federation for the CA, and simple-ca-trust, which adds a root CA
to the trust store. The units simple-ca.service, simple-ca-crl.service and
simple-ca-crl.timer run as the user simple-ca on the CA in /etc/simple-ca;
they are not enabled on install.

%prep
cp -p %{_sourcedir}/LICENSE %{_sourcedir}/systemd.md .

%install
install -d %{buildroot}%{_bindir} %{buildroot}%{_unitdir}
install -m 0755 %{_sourcedir}/bin/* %{buildroot}%{_bindir}/
install -m 0644 %{_sourcedir}/units/* %{buildroot}%{_unitdir}/
install -D -m 0644 %{_sourcedir}/simple-ca.sysusers %{buildroot}%{_sysusersdir}/simple-ca.conf

%post
%systemd_post simple-ca.service simple-ca-crl.service simple-ca-crl.timer
# An existing CA directory keeps its owner and mode.
if [ ! -d %{_sysconfdir}/simple-ca ]; then
    install -d -o simple-ca -g simple-ca -m 750 %{_sysconfdir}/simple-ca
fi

%preun
%systemd_preun simple-ca.service simple-ca-crl.service simple-ca-crl.timer

%postun
%systemd_postun_with_restart simple-ca.service simple-ca-crl.timer

%files
%license LICENSE
%doc systemd.md
%{_bindir}/simple-ca
%{_bindir}/request-cert
%{_bindir}/token-setup
%{_bindir}/request-token
%{_bindir}/simple-ca-wif
%{_bindir}/simple-ca-trust
%{_unitdir}/simple-ca.service
%{_unitdir}/simple-ca-crl.service
%{_unitdir}/simple-ca-crl.timer
%{_sysusersdir}/simple-ca.conf

