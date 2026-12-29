# Synthetic certificate of a compromised authority

`issuer-certificate.pem` is a self-signed test authority that only borrows the
subject of one of the authorities listed in
`lib/core/compromised_authorities.dart`; its key is another one, and is not
stored. `server-certificate.pem` is a server certificate it issued for
`api-bootstrap.invalid`. The other `server-certificate-*.pem` are the same,
with the name of the authority written in another way in their issuer: in lower
case, with two spaces and a tab, as a BMPString. All are valid from 1 January
2020 to 1 January 2040.

`server-private-key.pem` is a deliberately public key created solely for this
local test server. Never use it in production.
