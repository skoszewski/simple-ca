# The program is a static Go executable without sources in the package, so it gives no debuginfo.
%global debug_package %{nil}

Name:           simple-ca-lite
Version:        %{rpm_version}
Release:        %{rpm_release}%{?dist}
Summary:        Certificate commands of the simple-ca certificate authority
License:        MIT
URL:            https://github.com/skoszewski/simple-ca

%description
simple-ca-lite keeps a root CA and its issuing CAs in a directory, issues and
revokes certificates, publishes CRLs and encrypts or decrypts the private
keys, with the ca, cert, crl and key commands of simple-ca. It has no HTTP
server, no tokens and no embedded documentation.

Its CA directory is that of simple-ca, so either program works on it.

%prep
cp -p %{_sourcedir}/LICENSE %{_sourcedir}/simple-ca-lite.md .

%install
install -D -m 0755 %{_sourcedir}/bin/simple-ca-lite %{buildroot}%{_bindir}/simple-ca-lite

%files
%license LICENSE
%doc simple-ca-lite.md
%{_bindir}/simple-ca-lite

