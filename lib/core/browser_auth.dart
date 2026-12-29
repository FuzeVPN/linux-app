// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart';

import 'diagnostic_log.dart';
import 'platform_features.dart';

/// Only fixed references are exposed. URLs, authorization codes, PKCE proofs
/// and operating-system messages never enter exception text or diagnostics.
class BrowserAuthException implements Exception, DiagnosticFailureDetails {
  const BrowserAuthException._(this.code);

  static const canceled = BrowserAuthException._('browser_auth_canceled');
  static const timeout = BrowserAuthException._('browser_auth_timeout');
  static const denied = BrowserAuthException._('browser_auth_denied');
  static const callbackUnavailable = BrowserAuthException._(
    'browser_auth_callback_unavailable',
  );
  static const launchFailed = BrowserAuthException._(
    'browser_auth_launch_failed',
  );
  static const invalidResponse = BrowserAuthException._(
    'browser_auth_invalid_response',
  );

  final String code;

  @override
  String get diagnosticFailureCode => code;

  @override
  int? get diagnosticWindowsError => null;

  @override
  int? get diagnosticHttpStatus => null;

  @override
  String toString() => 'BrowserAuthException($code)';
}

/// Localized, public text only. Each attempt snapshots its selected language.
class BrowserAuthPageTexts {
  const BrowserAuthPageTexts({
    required this.languageTag,
    required this.isRightToLeft,
    required this.receivedTitle,
    required this.receivedMessage,
    required this.deniedTitle,
    required this.deniedMessage,
    required this.invalidTitle,
    required this.invalidMessage,
  });

  static const french = BrowserAuthPageTexts(
    languageTag: 'fr',
    isRightToLeft: false,
    receivedTitle: 'Autorisation reçue',
    receivedMessage: 'Revenez dans FuzeVPN pour terminer la connexion.',
    deniedTitle: 'Autorisation refusée',
    deniedMessage: 'La connexion a été annulée dans le navigateur.',
    invalidTitle: 'Demande invalide',
    invalidMessage:
        'La réponse de connexion du navigateur est invalide. Recommencez depuis FuzeVPN.',
  );

  final String languageTag;
  final bool isRightToLeft;
  final String receivedTitle;
  final String receivedMessage;
  final String deniedTitle;
  final String deniedMessage;
  final String invalidTitle;
  final String invalidMessage;

  String get receivedPage => _page(receivedTitle, receivedMessage);
  String get deniedPage => _page(deniedTitle, deniedMessage);
  String get invalidPage => _page(invalidTitle, invalidMessage);

  String _page(String title, String message) {
    const textEscape = HtmlEscape(HtmlEscapeMode.element);
    const attributeEscape = HtmlEscape(HtmlEscapeMode.attribute);
    final direction = isRightToLeft ? 'rtl' : 'ltr';
    return '<!doctype html><html lang="${attributeEscape.convert(languageTag)}" '
        'dir="$direction"><head>'
        '<meta charset="utf-8"><meta name="viewport" '
        'content="width=device-width,initial-scale=1"><title>FuzeVPN</title>'
        '<style>html{color-scheme:light dark}body{margin:0;min-height:100vh;'
        'display:grid;place-items:center;background:#101a22;color:#f4f1e9;'
        'font:17px/1.6 system-ui,sans-serif}main{max-width:540px;margin:24px;'
        'padding:36px;border:1px solid #45505a;border-radius:18px}'
        'strong{color:#f5cb58;letter-spacing:.03em}h1{font-size:28px;'
        'line-height:1.25}p{color:#c9ced1;margin-bottom:0}</style>'
        '</head><body><main><strong>FuzeVPN</strong>'
        '<h1>${textEscape.convert(title)}</h1>'
        '<p>${textEscape.convert(message)}</p></main></body></html>';
  }
}

/// Reserves the callback before the caller opens the system browser. There is
/// no wildcard interface, fixed port, Windows URL protocol or privileged work.
class BrowserAuth {
  BrowserAuth({
    this.timeout = const Duration(minutes: 10),
    this.pageTexts = BrowserAuthPageTexts.french,
  }) {
    if (timeout <= Duration.zero) {
      throw ArgumentError('Browser authorization timeout must be positive.');
    }
  }

  final Duration timeout;
  BrowserAuthPageTexts pageTexts;

  static const callbackPath = '/auth/callback';
  static final _verifierFormat = RegExp(r'^[A-Za-z0-9._~-]{43,128}$');

  /// RFC 7636 S256 hashes the ASCII verifier exactly as supplied.
  static String pkceChallenge(String verifier) {
    if (_verifierFormat.firstMatch(verifier)?.end != verifier.length) {
      throw ArgumentError('Invalid PKCE verifier format.');
    }
    return _base64Url(sha256.convert(ascii.encode(verifier)).bytes);
  }

  Future<BrowserAuthAttempt> start() async {
    final selectedPageTexts = pageTexts;
    final clock = Stopwatch()..start();
    final String state;
    final String verifier;
    try {
      final random = Random.secure();
      state = _randomSecret(random);
      verifier = _randomSecret(random);
    } catch (_) {
      throw const BrowserAuthException._('browser_auth_callback_unavailable');
    }
    var expired = false;
    final binding = HttpServer.bind(
      InternetAddress.loopbackIPv4,
      0,
      shared: false,
      backlog: 8,
    );
    // Future.timeout alone does not close a socket bound after the timeout.
    unawaited(
      binding.then<void>((lateServer) {
        if (expired) unawaited(lateServer.close(force: true));
      }, onError: (Object _, StackTrace _) {}),
    );
    try {
      final server = await binding.timeout(timeout);
      final remaining = timeout - clock.elapsed;
      if (remaining <= Duration.zero) {
        await server.close(force: true);
        throw const BrowserAuthException._('browser_auth_timeout');
      }
      if (server.port < 1024 || server.port > 65535) {
        await server.close(force: true);
        throw const BrowserAuthException._('browser_auth_callback_unavailable');
      }
      return BrowserAuthAttempt._(
        server,
        state,
        verifier,
        pkceChallenge(verifier),
        remaining,
        selectedPageTexts,
      );
    } on TimeoutException {
      expired = true;
      throw const BrowserAuthException._('browser_auth_timeout');
    } on BrowserAuthException {
      rethrow;
    } catch (_) {
      throw const BrowserAuthException._('browser_auth_callback_unavailable');
    }
  }

  static String _randomSecret(Random random) =>
      _base64Url(List<int>.generate(32, (_) => random.nextInt(256)));

  static String _base64Url(List<int> bytes) =>
      base64Url.encode(bytes).replaceAll('=', '');
}

class BrowserAuthAttempt {
  BrowserAuthAttempt._(
    HttpServer server,
    this._state,
    this._codeVerifier,
    this._codeChallenge,
    Duration timeout,
    this._pageTexts,
  ) : _server = server,
      redirectUri = Uri(
        scheme: 'http',
        host: '127.0.0.1',
        port: server.port,
        path: BrowserAuth.callbackPath,
      ) {
    // Cancellation may occur while launchUrl is still pending. Attach an error
    // handler immediately; callers still receive the original failed future.
    unawaited(
      _callback.future.then<void>((_) {}, onError: (Object _, StackTrace _) {}),
    );
    _subscription = _server.listen(
      (request) => unawaited(_handle(request)),
      onError: (Object _, StackTrace _) => unawaited(
        _fail(
          const BrowserAuthException._('browser_auth_callback_unavailable'),
        ),
      ),
      onDone: () {
        if (!_settled) {
          unawaited(
            _fail(
              const BrowserAuthException._('browser_auth_callback_unavailable'),
            ),
          );
        }
      },
    );
    _timer = Timer(
      timeout,
      () => unawaited(
        _fail(const BrowserAuthException._('browser_auth_timeout')),
      ),
    );
  }

  final Uri redirectUri;
  String? _codeVerifier;
  String? _state;
  String? _codeChallenge;
  String get codeVerifier => _availableProof(_codeVerifier);
  String get state => _availableProof(_state);
  String get codeChallenge => _availableProof(_codeChallenge);
  final HttpServer _server;
  final BrowserAuthPageTexts _pageTexts;
  final Completer<String> _callback = Completer<String>();
  StreamSubscription<HttpRequest>? _subscription;
  Timer? _timer;
  bool _settled = false;
  Future<void>? _closing;

  Future<String> get callback => _callback.future;

  static String _availableProof(String? value) {
    if (value == null) {
      throw const BrowserAuthException._('browser_auth_canceled');
    }
    return value;
  }

  Uri authorizationUri(Uri endpoint, String clientId) {
    if (!endpoint.isAbsolute ||
        !const {'https', 'http'}.contains(endpoint.scheme) ||
        endpoint.host.isEmpty ||
        endpoint.userInfo.isNotEmpty ||
        endpoint.query.isNotEmpty ||
        endpoint.hasFragment ||
        clientId.isEmpty ||
        clientId.codeUnits.any((unit) => unit <= 32 || unit == 127)) {
      throw ArgumentError('Invalid browser authorization endpoint or client.');
    }
    return endpoint.replace(
      queryParameters: {
        'client_id': clientId,
        'redirect_uri': redirectUri.toString(),
        'state': state,
        'code_challenge': codeChallenge,
        'code_challenge_method': 'S256',
      },
    );
  }

  Future<void> cancel() =>
      _fail(const BrowserAuthException._('browser_auth_canceled'));

  Future<void> dispose() => cancel();

  Future<void> _handle(HttpRequest request) async {
    if (_settled) {
      await _respond(request, HttpStatus.gone, _pageTexts.invalidPage);
      return;
    }
    try {
      // Every local account can reach 127.0.0.1, and on Linux the state and
      // PKCE challenge of the authorization URL are readable by all in the
      // browser's /proc/<pid>/cmdline. Only a socket of this account may
      // deliver the callback; others are refused before the state is read,
      // without consuming the attempt.
      if (PlatformFeatures.isLinux &&
          !await peerOwnedByCurrentUser(
            request.connectionInfo?.remotePort,
            redirectUri.port,
          )) {
        await _respond(request, HttpStatus.forbidden, _pageTexts.invalidPage);
        return;
      }
      // Another callback may have settled the attempt meanwhile.
      if (_settled) {
        await _respond(request, HttpStatus.gone, _pageTexts.invalidPage);
        return;
      }
      if (request.method != 'GET') {
        request.response.headers.set(HttpHeaders.allowHeader, 'GET');
        await _respond(
          request,
          HttpStatus.methodNotAllowed,
          _pageTexts.invalidPage,
        );
        return;
      }
      final uri = request.uri;
      if (uri.toString().length > 2048 ||
          uri.hasScheme ||
          uri.hasAuthority ||
          uri.hasFragment ||
          uri.path != redirectUri.path ||
          request.headers.value(HttpHeaders.hostHeader) !=
              '127.0.0.1:${redirectUri.port}' ||
          request.connectionInfo?.remoteAddress.address != '127.0.0.1') {
        await _respond(request, HttpStatus.badRequest, _pageTexts.invalidPage);
        return;
      }
      final parameters = uri.queryParametersAll;
      final callbackState = parameters['state'];
      if (parameters.length != 2 ||
          parameters.values.any((values) => values.length != 1) ||
          callbackState == null ||
          !_canonicalSecret(callbackState.single) ||
          !_sameState(callbackState.single)) {
        await _respond(request, HttpStatus.badRequest, _pageTexts.invalidPage);
        return;
      }
      final code = parameters['code']?.single;
      final denied = parameters['error']?.single == 'access_denied';
      if ((code == null || !_canonicalSecret(code)) && !denied) {
        await _respond(request, HttpStatus.badRequest, _pageTexts.invalidPage);
        return;
      }
      // Accept exactly one valid callback. Invalid or unrelated localhost
      // traffic cannot consume the legitimate browser authorization attempt.
      _settled = true;
      _timer?.cancel();
      _timer = null;
      await _respond(
        request,
        HttpStatus.ok,
        denied ? _pageTexts.deniedPage : _pageTexts.receivedPage,
      );
      await _close();
      if (_callback.isCompleted) return;
      if (denied) {
        _discardProofs();
        _callback.completeError(
          const BrowserAuthException._('browser_auth_denied'),
        );
      } else {
        _callback.complete(code!);
      }
    } catch (_) {
      // Malformed HTTP/query input is neither logged nor reflected in HTML.
      if (!_settled) {
        await _respond(request, HttpStatus.badRequest, _pageTexts.invalidPage);
      }
    }
  }

  /// Whether the loopback client socket from [peerPort] to [serverPort]
  /// belongs to the account running this interface (Linux). Tests replace
  /// it; production reads the kernel's socket tables.
  static Future<bool> Function(int? peerPort, int serverPort)
  peerOwnedByCurrentUser = _peerOwnedByCurrentUser;

  static Future<bool> _peerOwnedByCurrentUser(
    int? peerPort,
    int serverPort,
  ) async {
    if (peerPort == null) return false;
    try {
      final uid = currentUid(await File('/proc/self/status').readAsString());
      if (uid == null) return false;
      for (final table in ['/proc/net/tcp', '/proc/net/tcp6']) {
        final owner = loopbackSocketOwner(
          await File(table).readAsString(),
          peerPort,
          serverPort,
        );
        if (owner != null) return owner == uid;
      }
    } catch (_) {
      // Unknown owner: refused like another account's socket.
    }
    return false;
  }

  /// The real uid in the text of /proc/self/status.
  static int? currentUid(String status) {
    for (final line in const LineSplitter().convert(status)) {
      if (!line.startsWith('Uid:')) continue;
      final fields = line.substring(4).trim().split(RegExp(r'\s+'));
      return fields.isEmpty ? null : int.tryParse(fields.first);
    }
    return null;
  }

  /// The uid owning the socket connected from 127.0.0.1:[peerPort] to
  /// 127.0.0.1:[serverPort] in a /proc/net/tcp or tcp6 table, or null when
  /// none is listed. Addresses are hexadecimal words in host byte order
  /// (IPv4-mapped in tcp6). Only an established socket names its owner: one
  /// its program has closed is listed as uid 0, root's.
  static int? loopbackSocketOwner(String table, int peerPort, int serverPort) {
    final lines = const LineSplitter().convert(table);
    for (final line in lines.skip(1)) {
      final fields = line.trim().split(RegExp(r'\s+'));
      if (fields.length < 8 || fields[3] != _tcpEstablished) continue;
      if (_loopbackEndpointPort(fields[1]) != peerPort ||
          _loopbackEndpointPort(fields[2]) != serverPort) {
        continue;
      }
      return int.tryParse(fields[7]);
    }
    return null;
  }

  static const _tcpEstablished = '01';
  static const _loopbackWords = {'0100007F', '7F000001'};
  // ::ffff:0:0/96 printed as three little- or big-endian words.
  static const _mappedPrefixes = {
    '0000000000000000FFFF0000',
    '00000000000000000000FFFF',
  };

  static int? _loopbackEndpointPort(String endpoint) {
    final separator = endpoint.indexOf(':');
    if (separator < 0) return null;
    final address = endpoint.substring(0, separator).toUpperCase();
    final ipv4 = address.length == 8
        ? address
        : address.length == 32 &&
              _mappedPrefixes.contains(address.substring(0, 24))
        ? address.substring(24)
        : null;
    if (ipv4 == null || !_loopbackWords.contains(ipv4)) return null;
    return int.tryParse(endpoint.substring(separator + 1), radix: 16);
  }

  static final _secretFormat = RegExp(r'^[A-Za-z0-9_-]{43}$');

  static bool _canonicalSecret(String value) {
    if (!_secretFormat.hasMatch(value)) return false;
    try {
      final bytes = base64Url.decode('$value=');
      return bytes.length == 32 && BrowserAuth._base64Url(bytes) == value;
    } on FormatException {
      return false;
    }
  }

  bool _sameState(String value) {
    var difference = value.length ^ state.length;
    for (var index = 0; index < state.length; index++) {
      difference |= state.codeUnitAt(index) ^ value.codeUnitAt(index);
    }
    return difference == 0;
  }

  Future<void> _fail(BrowserAuthException error) async {
    if (_settled) {
      await _close();
      _discardProofs();
      if (!_callback.isCompleted) _callback.completeError(error);
      return;
    }
    _settled = true;
    _timer?.cancel();
    _timer = null;
    await _close();
    _discardProofs();
    if (!_callback.isCompleted) _callback.completeError(error);
  }

  void _discardProofs() {
    _codeVerifier = null;
    _state = null;
    _codeChallenge = null;
  }

  Future<void> _close() => _closing ??= _closeServer();

  Future<void> _closeServer() async {
    try {
      await _server.close(force: true);
    } catch (_) {
      // An already closed socket needs no further action or diagnostics.
    }
    try {
      await _subscription?.cancel();
    } catch (_) {
      // Closing may already have disposed the request stream.
    }
    _subscription = null;
  }

  static Future<void> _respond(
    HttpRequest request,
    int status,
    String page,
  ) async {
    try {
      final response = request.response;
      response.statusCode = status;
      response.persistentConnection = false;
      response.headers
        ..contentType = ContentType.html
        ..set(HttpHeaders.cacheControlHeader, 'no-store')
        ..set(HttpHeaders.pragmaHeader, 'no-cache')
        ..set('Referrer-Policy', 'no-referrer')
        ..set('X-Content-Type-Options', 'nosniff')
        ..set(
          'Content-Security-Policy',
          "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; "
              "form-action 'none'; frame-ancestors 'none'",
        );
      response.write(page);
      await response.close().timeout(const Duration(seconds: 1));
    } catch (_) {
      try {
        final socket = await request.response
            .detachSocket(writeHeaders: false)
            .timeout(const Duration(seconds: 1));
        socket.destroy();
      } catch (_) {
        // A disconnected peer must not interrupt completion or cancellation.
      }
    }
  }
}
