// SPDX-License-Identifier: MPL-2.0
abstract final class BrandConfig {
  static const appName = 'FuzeVPN';

  /// Set by the package build (--dart-define=FUZEVPN_VERSION=x.y.z).
  static const appVersion = String.fromEnvironment(
    'FUZEVPN_VERSION',
    defaultValue: '1.0.7',
  );
  static const apiBaseUrl = 'https://api.fuzevpn.com';

  static const _publicHost = 'fuzevpn.com';
  static const _portalHost = 'app.fuzevpn.com';
  static const supportedWebsiteLocales = {'fr', 'en', 'es', 'de', 'nl'};

  static String websiteLocale(String? languageCode) {
    final normalized = languageCode?.toLowerCase();
    return supportedWebsiteLocales.contains(normalized) ? normalized! : 'fr';
  }

  static Uri website(String? languageCode) =>
      Uri.https(_publicHost, '/${websiteLocale(languageCode)}/');

  static Uri support(String? languageCode) =>
      Uri.https(_publicHost, '/${websiteLocale(languageCode)}/support');

  static final portalLogin = Uri.https(_portalHost, '/login');

  /// The public client of the browser sign-in. PKCE, not this identifier,
  /// proves possession.
  ///
  /// `fuzevpn login` signs in as the same one: change `desktopClientID` in
  /// daemon/internal/cli/login.go with it (test/desktop_client_id_test.dart
  /// refuses two different values). The API accepts `fuzevpn-linux` since its
  /// migration 073, but the website still refuses it: both lines take it once
  /// the website is updated, not before.
  static const desktopClientId = 'fuzevpn-windows';
  static final portalWindowsConnect = Uri.https(
    _portalHost,
    '/desktop/connect',
  );
  static final portalRegister = Uri.https(_portalHost, '/register');
  static final portalDashboard = Uri.https(_portalHost, '/dashboard');
  static final portalVerifyEmail = Uri.https(_portalHost, '/verify-email');
}
