// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

/// The intermediate authorities of emSign whose private keys were generated
/// so weak that anyone can compute them (disclosed in October 2026). Whoever
/// does can issue a certificate for any name, and a system whose
/// `ca-certificates` package is older still trusts the roots above them. The
/// TLS library of this Flutter series does not refuse them by itself, as Go
/// does for the service and the command.
///
/// Each of them, whatever root signed it, has a path length of zero: it
/// issues the certificate of the server directly, which therefore names it.
const _compromisedAuthorities = <String>{
  'EM DV TLS CA - G3B',
  'EM DV TLS CA - G3C',
  'EM OV TLS CA - G3B',
  'EM OV TLS CA - G3C',
  'EM EV TLS CA - G3B',
  'EM EV TLS CA - G3C',
  'EM OV CS CA - G3B',
  'EM OV CS CA - G3C',
};

/// Throws when [certificate], accepted by the TLS handshake, was issued by
/// one of those authorities. To be called before anything is sent.
///
/// The issuer is written by whoever signed the certificate. The TLS library
/// takes it for the name of the authority whatever its case, its white space
/// and its string type, so it is compared the same way. The type shows as
/// `\x00` before each character, a white space other than the space as
/// `\x09` to `\x0D`.
void refuseCompromisedIssuer(X509Certificate? certificate) {
  final issuer = (certificate?.issuer ?? '')
      .toLowerCase()
      .replaceAll(r'\x00', '')
      .replaceAll(RegExp(r'(?:\\x0[9a-d]|\s)+'), ' ');
  for (final authority in _compromisedAuthorities) {
    if (issuer.contains(authority.toLowerCase())) {
      throw const HandshakeException(
        'CERTIFICATE_VERIFY_FAILED: certificate revoked',
      );
    }
  }
}
