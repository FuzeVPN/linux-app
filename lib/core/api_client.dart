// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/services.dart';

import '../brand_config.dart';
import 'compromised_authorities.dart';
import 'diagnostic_log.dart';
import 'diagnostics_models.dart';
import 'dns_filter.dart';
import 'amneziawg_models.dart';
import 'models.dart';
import 'platform_features.dart';
import 'wireguard_bridge.dart';
import 'windows_update_models.dart';
import 'windows_tls_trust.dart';

/// A deliberately small representation of an API error.
///
/// It keeps only the stable fields the UI is allowed to act upon. Response
/// bodies, headers other than Retry-After, credentials and VPN configuration
/// are intentionally discarded.
const _apiTraceZoneKey = #fuzeApiTraceRequest;

class ApiException implements Exception, DiagnosticFailureDetails {
  const ApiException({
    required this.statusCode,
    required this.errorCode,
    this.retryAfterSeconds,
    this.observedHttpStatus,
    this.localErrorCode,
    this.windowsError,
    this.unreadableBody = false,
  });

  final int statusCode;
  final String errorCode;
  final int? retryAfterSeconds;

  /// Null for locally synthesized transport failures, not an observed HTTP reply.
  final int? observedHttpStatus;

  /// Allowlisted local failure, never native exception text or credentials.
  final String? localErrorCode;
  final int? windowsError;

  /// The server refused the request, but its explanation was lost: the body
  /// was cut, too long or not text. [errorCode] then says nothing, and the
  /// status alone never proves a lasting refusal: the request may be sent
  /// again, and what was obtained before stays usable.
  final bool unreadableBody;

  String get diagnosticErrorCode => localErrorCode ?? errorCode;

  @override
  String get diagnosticFailureCode =>
      localErrorCode ??
      (browserAuthTraceCodes.contains(errorCode) ||
              deviceEnrollmentTraceCodes.contains(errorCode)
          ? errorCode
          : diagnosticCode(errorCode));
  @override
  int? get diagnosticWindowsError => windowsError;
  @override
  int? get diagnosticHttpStatus => observedHttpStatus;

  static const _resolverLocalCodes = <String>{
    'api_bootstrap_unavailable',
    'api_resolver_invalid_response',
    'native_bridge_unavailable',
    'native_operation_failed',
    'broker_busy',
    'broker_protocol_error',
    'broker_response_timeout',
    'broker_unavailable',
    'broker_write_failed',
    'maintenance_in_progress',
    'permission_denied',
    'runtime_owned_by_another_user',
    'runtime_detection_failed',
    'runtime_status_unavailable',
    'runtime_unavailable',
    'service_configuration_mismatch',
    'service_unavailable',
    // fuzevpnd found a captive portal while the protection is prepared.
    'captive_portal_suspected',
    // A clock the prepared protection keeps from synchronizing (fuzevpnd
    // reports it from connection attempts; kept here so that it is never
    // read as an unknown failure).
    'clock_unsynchronized',
    // fuzevpnd could not resolve the API under the prepared protection and
    // found this computer offline (no usable link or no default route).
    'network_unavailable',
  };

  static ApiException _resolverFailure(Object error) {
    String? code;
    int? windowsError;
    if (error is PlatformException &&
        _resolverLocalCodes.contains(error.code)) {
      code = error.code;
      final details = error.details;
      final value = details is Map ? details['win32_error'] : null;
      if (value is int && value >= 0 && value <= 0xffffffff) {
        windowsError = value;
      }
    } else if (error is MissingPluginException) {
      code = 'native_bridge_unavailable';
    } else if (error is FormatException || error is TypeError) {
      code = 'api_resolver_invalid_response';
    } else if (error is TimeoutException) {
      code = 'network_timeout';
    } else {
      code = 'native_operation_failed';
    }
    return ApiException(
      statusCode: 503,
      errorCode: 'api_resolution_unavailable',
      localErrorCode: code,
      windowsError: windowsError,
    );
  }

  /// An intermediary status or an inconsistent body cannot revoke a session.
  bool get isUnauthorized =>
      statusCode == HttpStatus.unauthorized && errorCode == 'unauthorized';

  /// [body] is null when it could not be read. The status and the server's
  /// delay arrived before it and still count.
  factory ApiException.fromResponse({
    required int statusCode,
    required String? body,
    String? retryAfterHeader,
    DateTime? now,
  }) {
    var errorCode = 'api_error';
    int? retryAfterSeconds = _retryAfter(retryAfterHeader, now: now);
    try {
      final decoded = jsonDecode(body ?? '');
      if (decoded is Map<String, dynamic>) {
        final candidate = decoded['error'];
        if (candidate is String && _isStableErrorCode(candidate)) {
          errorCode = candidate;
        }
        retryAfterSeconds ??= _retryAfterValue(decoded['retry_after_seconds']);
      }
    } catch (_) {
      // A malformed error response is still represented without retaining it.
    }
    return ApiException(
      statusCode: statusCode,
      errorCode: errorCode,
      retryAfterSeconds: retryAfterSeconds,
      observedHttpStatus: statusCode,
      unreadableBody: body == null,
    );
  }

  static bool _isStableErrorCode(String value) =>
      RegExp(r'^[a-z0-9_]{1,64}$').hasMatch(value);

  static int? _retryAfter(String? value, {DateTime? now}) {
    if (value == null) return null;
    final numeric = _retryAfterValue(value);
    if (numeric != null) return numeric;
    try {
      final clock = (now ?? DateTime.now()).toUtc();
      final text = value.trim();
      var date = HttpDate.parse(text).toUtc();
      final shortYear = RegExp(
        r'^(Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), '
        r'\d{2}-[A-Za-z]{3}-(\d{2}) \d{2}:\d{2}:\d{2} GMT$',
      ).firstMatch(text);
      if (shortYear != null) {
        // Dart leaves RFC 850's two-digit year unexpanded. RFC 9110 section
        // 5.6.7 maps it to the most recent matching year at most 50 years ahead.
        final latest = DateTime.utc(
          clock.year + 50,
          clock.month,
          clock.day,
          clock.hour,
          clock.minute,
          clock.second,
          clock.millisecond,
          clock.microsecond,
        );
        var year = ((clock.year + 50) ~/ 100) * 100 + date.year;
        DateTime expand() => DateTime.utc(
          year,
          date.month,
          date.day,
          date.hour,
          date.minute,
          date.second,
        );
        var expanded = expand();
        if (expanded.isAfter(latest)) {
          year -= 100;
          expanded = expand();
        }
        date = expanded;
      }
      final difference = date.difference(clock);
      if (difference <= Duration.zero) return 0;
      // Round up so a fractional remaining second cannot resume an upload early.
      // Pending reports expire within 24 hours; a later date suspends them
      // through their entire remaining lifetime without an unbounded timer.
      final seconds = (difference.inMicroseconds + 999999) ~/ 1000000;
      return seconds > 86400 ? 86400 : seconds;
    } on HttpException {
      return null;
    } on FormatException {
      return null;
    }
  }

  static int? _retryAfterValue(Object? value) {
    if (value is String) {
      final text = value.trim();
      if (!RegExp(r'^[0-9]+$').hasMatch(text)) return null;
      final seconds = int.tryParse(text);
      // An overflowing positive delay still suspends reports through their
      // complete lifetime; it must not turn into the short fallback delay.
      return seconds == null || seconds > 86400 ? 86400 : seconds;
    }
    if (value is int) {
      return value < 0 ? null : (value > 86400 ? 86400 : value);
    }
    if (value is! num ||
        !value.isFinite ||
        value < 0 ||
        value != value.truncateToDouble()) {
      return null;
    }
    return value >= 86400 ? 86400 : value.toInt();
  }

  @override
  String toString() => retryAfterSeconds == null
      ? 'ApiException(statusCode: $statusCode, errorCode: $errorCode)'
      : 'ApiException(statusCode: $statusCode, errorCode: $errorCode, retryAfterSeconds: $retryAfterSeconds)';
}

/// Cancels one diagnostics request without closing the shared API transport.
class DiagnosticRequestCancellation {
  final _cancelled = Completer<void>();
  void Function()? _abort;
  bool get isCancelled => _cancelled.isCompleted;
  void cancel() {
    if (isCancelled) return;
    _cancelled.complete();
    _abort?.call();
  }

  void check() {
    if (isCancelled) throw const DiagnosticsFailure('diagnostic_cancelled');
  }

  Future<T> wait<T>(Future<T> work) => Future.any([
    work,
    _cancelled.future.then<T>(
      (_) => throw const DiagnosticsFailure('diagnostic_cancelled'),
    ),
  ]);
}

class _WindowsUpdateCache {
  WindowsUpdateRelease? release;
  String? etag;
  Duration? cachedAt;
  Duration freshness = const Duration(seconds: 60);
  Future<WindowsUpdateRelease?>? request;
  bool requestRevalidates = false;
}

class ApiClient {
  static final _deviceMutationGuard = Object();

  /// Carry a command's validity check through connection setup and the
  /// optional second HTTP attempt after session renewal. Other simultaneous
  /// API calls must never inherit the command's cancellation state.
  static Future<T> withDeviceMutationGuard<T>(
    Future<void> Function() validate,
    Future<T> Function() action,
  ) => runZoned(action, zoneValues: {_deviceMutationGuard: validate});

  static final _dispatchReport = Object();

  /// Runs [action] and tells [report] what became of each request it makes:
  /// false when no connection was opened for it, so that nothing can have
  /// reached the API, true right before one is sent.
  static Future<T> withDispatchReport<T>(
    void Function(bool sent) report,
    Future<T> Function() action,
  ) => runZoned(action, zoneValues: {_dispatchReport: report});

  /// Public for the doubles of this client.
  static void reportDispatch({required bool sent}) =>
      (Zone.current[_dispatchReport] as void Function(bool)?)?.call(sent);

  static final _requestRecovery = Object();

  /// Runs [action]. When one of its requests fails, [recover] may open another
  /// way to the API and return true, and that request is then sent once more.
  /// What [action] leaves behind it fails as usual.
  static Future<T> withRequestRecovery<T>(
    Future<bool> Function(Object error) recover,
    Future<T> Function() action,
  ) async {
    var running = true;
    Future<bool> whileRunning(Object error) async =>
        running && await recover(error);
    try {
      return await runZoned(
        action,
        zoneValues: {_requestRecovery: whileRunning},
      );
    } finally {
      running = false;
    }
  }

  ApiClient({
    HttpClient? client,
    Uri? baseUri,
    Duration connectionTimeout = const Duration(seconds: 10),
    Duration requestTimeout = const Duration(seconds: 20),
    int maxResponseBytes = 1024 * 1024,
    Future<List<String>> Function()? resolveApiAddresses,
    SecurityContext? securityContext,
    Future<Uint8List?> Function(Uint8List, String)? verifyApiCertificate,
    DateTime Function()? retryAfterClock,
    this.windowsUpdateClock,
    Duration addressFallbackDelay = const Duration(seconds: 3),
    Future<List<InternetAddress>> Function(String host)? lookupApiHost,
  }) : assert(connectionTimeout > Duration.zero),
       assert(addressFallbackDelay > Duration.zero),
       _addressFallbackDelay = addressFallbackDelay,
       _lookupApiHost = lookupApiHost ?? InternetAddress.lookup,
       assert(requestTimeout > Duration.zero),
       assert(maxResponseBytes > 0),
       _client = client ?? HttpClient(context: securityContext),
       _ownsClient = client == null,
       _connectionTimeout = connectionTimeout,
       _baseUri = baseUri ?? Uri.parse(baseUrl),
       _requestTimeout = requestTimeout,
       _maxResponseBytes = maxResponseBytes,
       _retryAfterClock = retryAfterClock ?? DateTime.now,
       _securityContext = securityContext {
    _verifyApiCertificate =
        verifyApiCertificate ??
        (Platform.isWindows &&
                _baseUri.origin == Uri.parse(baseUrl).origin &&
                securityContext == null
            ? WindowsTlsTrust().verifyApiCertificate
            : null);
    _resolveApiAddresses =
        resolveApiAddresses ??
        ((Platform.isWindows || Platform.isLinux) &&
                _baseUri.origin == Uri.parse(baseUrl).origin
            ? WireGuardBridge().resolveApiAddresses
            : null);
    _configureClient();
  }

  void _configureClient() {
    _client.connectionTimeout = _connectionTimeout;
    if (_resolveApiAddresses != null) {
      // dart:io would otherwise take a proxy from http_proxy/https_proxy
      // (common on Linux) and the factory below refuses proxies: the API is
      // always reached directly at the addresses the service resolved.
      _client.findProxy = (_) => 'DIRECT';
      // HttpClient's custom connection factory owns TLS as well as TCP.
      // Connect to a native-resolved IP, then authenticate the ORIGINAL URI
      // hostname with RawSecureSocket.secure (including SNI). Never accept an
      // invalid certificate or fall back to the shared system DNS resolver.
      _client.connectionFactory = (uri, proxyHost, proxyPort) async {
        if (uri.origin != _baseUri.origin ||
            uri.scheme != 'https' ||
            proxyHost != null ||
            proxyPort != null) {
          throw const ApiException(
            statusCode: 502,
            errorCode: 'api_transport_unsupported',
          );
        }
        final route = _routeGeneration;
        final addresses = _addressGeneration;
        final attempt = _ResolvedApiConnection(
          uri: uri,
          resolve: _resolvedAddresses,
          context: _securityContext,
          timeout: _connectionTimeout,
          fallbackDelay: _addressFallbackDelay,
          lookupHost: _lookupApiHost,
          isCurrentRoute: () => route == _routeGeneration,
          onAddressesFailed: () {
            if (addresses == _addressGeneration) _forgetAddresses();
          },
          recoverTlsTrust: _verifyApiCertificate == null
              ? null
              : (certificate) => _recoverApiTlsTrust(certificate, uri.host),
        );
        final socket = attempt.connect();
        // A resolver may fail in the microtask that precedes HttpClient's
        // subscription to the returned ConnectionTask. Observe that future
        // immediately while preserving the same error for HttpClient.
        unawaited(
          socket.then<void>((_) {}, onError: (Object _, StackTrace _) {}),
        );
        return ConnectionTask.fromSocket(socket, attempt.cancel);
      };
    }
  }

  static const baseUrl = BrandConfig.apiBaseUrl;
  HttpClient _client;
  final bool _ownsClient;
  final Duration _connectionTimeout;
  final Uri _baseUri;
  final Duration _requestTimeout;
  final int _maxResponseBytes;
  final DateTime Function() _retryAfterClock;
  final _responseClocks = Expando<Stopwatch>();
  final _responseRequestIds = Expando<int>();
  SecurityContext? _securityContext;
  Future<Uint8List?> Function(Uint8List, String)? _verifyApiCertificate;
  Future<SecurityContext?>? _tlsTrustRecovery;
  bool _closed = false;

  /// Own each request until its response body is finished. A client closed
  /// gracefully cannot be forgotten while [close] may still have to abort it.
  final _activeRequests = <HttpClient, int>{};
  final _responseClients = Expando<HttpClient>();

  /// Clients replaced by [resetConnections] with requests still in flight.
  final _retiredClients = <HttpClient>{};
  Future<List<String>> Function()? _resolveApiAddresses;

  /// How long an address of the API may take to connect and complete its
  /// TLS handshake before the next one is tried beside it. The earlier
  /// attempt keeps running until one of them wins.
  final Duration _addressFallbackDelay;

  /// The system resolver, for the addresses of the API while nothing blocks
  /// it.
  final Future<List<InternetAddress>> Function(String host) _lookupApiHost;
  Future<List<InternetAddress>>? _addressResolution;
  Stopwatch? _addressAge;
  int _addressGeneration = 0;
  int _routeGeneration = 0;
  final Duration Function()? windowsUpdateClock;

  /// Asked once when an authenticated request is answered 401 unauthorized:
  /// a token it returns is used for a single retry of that request.
  Future<String?> Function(String rejectedToken)? retryTokenAfterUnauthorized;
  final Stopwatch _windowsUpdateLifetime = Stopwatch()..start();
  final _windowsUpdateCaches = <String, _WindowsUpdateCache>{};

  Duration get _windowsUpdateNow =>
      windowsUpdateClock?.call() ?? _windowsUpdateLifetime.elapsed;

  /// Public release discovery. It never reads or changes account credentials.
  Future<WindowsUpdateRelease?> latestWindowsUpdate({
    String arch = 'x64',
    String channel = 'stable',
    WindowsUpdatePackage package = WindowsUpdatePackage.installer,
    bool revalidate = false,
  }) async {
    if (!const {'x64', 'arm64'}.contains(arch)) {
      throw const FormatException('Unsupported Windows update architecture.');
    }
    if (!const {'stable', 'beta'}.contains(channel)) {
      throw const FormatException('Unsupported Windows update channel.');
    }
    final cache = _windowsUpdateCaches.putIfAbsent(
      '$arch/$channel/${package.name}',
      _WindowsUpdateCache.new,
    );
    final cachedAt = cache.cachedAt;
    final age = cachedAt == null ? null : _windowsUpdateNow - cachedAt;
    if (!revalidate &&
        age != null &&
        age >= Duration.zero &&
        age < cache.freshness) {
      return cache.release;
    }
    final running = cache.request;
    if (running != null) {
      if (!revalidate || cache.requestRevalidates) return running;
      // A safety revalidation must not be satisfied by an ordinary in-flight
      // request that an intermediary could serve from its own cache.
      try {
        await running;
      } catch (_) {}
      return latestWindowsUpdate(
        arch: arch,
        channel: channel,
        package: package,
        revalidate: true,
      );
    }
    cache.requestRevalidates = revalidate;
    final request = _fetchWindowsUpdate(
      cache: cache,
      arch: arch,
      channel: channel,
      package: package,
      revalidate: revalidate,
    );
    cache.request = request;
    try {
      return await request;
    } finally {
      if (identical(cache.request, request)) {
        cache.request = null;
      }
    }
  }

  void _clearWindowsUpdateCache(_WindowsUpdateCache cache) {
    cache.release = null;
    cache.etag = null;
    cache.cachedAt = null;
    cache.freshness = const Duration(seconds: 60);
  }

  Future<WindowsUpdateRelease?> _fetchWindowsUpdate({
    required _WindowsUpdateCache cache,
    required String arch,
    required String channel,
    required WindowsUpdatePackage package,
    required bool revalidate,
  }) async {
    final previous = cache.release;
    final previousEtag = cache.etag;
    try {
      final response = await _request(
        'GET',
        '/v1/updates/windows/latest?arch=$arch&channel=$channel'
            '&package=${package.name}',
        cacheControl: revalidate ? 'no-cache' : 'max-age=60',
        ifNoneMatch: previousEtag,
        allowNotModified: true,
      );
      final body = await _readResponseBody(response);
      final etag = response.headers.value(HttpHeaders.etagHeader);
      if (etag != null &&
          (etag.length > 512 ||
              !RegExp(r'^(W/)?"[\x21\x23-\x7e]*"$').hasMatch(etag))) {
        throw const FormatException('Invalid update ETag.');
      }
      late final WindowsUpdateRelease release;
      if (response.statusCode == HttpStatus.notModified) {
        if (previous == null ||
            previousEtag == null ||
            body.isNotEmpty ||
            (etag != null &&
                etag.replaceFirst(RegExp(r'^W/'), '') !=
                    previousEtag.replaceFirst(RegExp(r'^W/'), ''))) {
          throw const FormatException(
            'Unexpected update revalidation response.',
          );
        }
        release = previous;
      } else {
        if (response.statusCode != HttpStatus.ok) {
          throw const FormatException('Invalid update response status.');
        }
        final decoded = jsonDecode(body);
        if (decoded is! Map<String, dynamic>) {
          throw const FormatException('Invalid update manifest.');
        }
        release = WindowsUpdateRelease.fromJson(decoded, package: package);
      }
      final cacheDirectives = _cacheDirectives(response);
      if (cacheDirectives.contains('no-store')) {
        _clearWindowsUpdateCache(cache);
      } else {
        cache.release = release;
        cache.etag =
            etag ??
            (response.statusCode == HttpStatus.notModified
                ? previousEtag
                : null);
        cache.cachedAt = _windowsUpdateNow;
        // A response may already have spent part of its lifetime in a CDN.
        // Do not add another full minute after receiving an aged response.
        var seconds = cacheDirectives.contains('no-cache') ? 0 : 60;
        for (final directive in cacheDirectives) {
          if (!directive.startsWith('max-age=')) continue;
          final maximum = int.tryParse(directive.substring(8));
          if (maximum == null || maximum < 0) {
            seconds = 0;
          } else if (maximum < seconds) {
            seconds = maximum;
          }
        }
        final ageHeader = response.headers.value(HttpHeaders.ageHeader);
        final responseAge = ageHeader == null ? 0 : int.tryParse(ageHeader);
        seconds = responseAge == null || responseAge < 0
            ? 0
            : (seconds - responseAge).clamp(0, 60);
        cache.freshness = Duration(seconds: seconds);
      }
      return release;
    } on ApiException catch (error) {
      _clearWindowsUpdateCache(cache);
      if (error.statusCode == HttpStatus.notFound &&
          error.errorCode == 'update_not_available') {
        cache.cachedAt = _windowsUpdateNow;
        return null;
      }
      rethrow;
    } catch (_) {
      _clearWindowsUpdateCache(cache);
      rethrow;
    }
  }

  /// The route to the API may have changed: the addresses are resolved
  /// again, and an answer of the service about the previous route no longer
  /// permits the system DNS.
  void invalidateBootstrapCache() {
    _routeGeneration++;
    _forgetAddresses();
  }

  /// The addresses did not work. The route is the same: a request that is
  /// still resolving goes on.
  void _forgetAddresses() {
    _addressGeneration++;
    _addressResolution = null;
    _addressAge = null;
  }

  /// The route to the API changed: a tunnel came up or went down. An idle
  /// keep-alive socket keeps the source address of its old route, and a
  /// request reusing it waits for its whole timeout. Later requests use a
  /// new client with the same resolver, TLS and proxy policy, and resolve
  /// the API addresses again. Requests already started on the old client
  /// keep it: closing an HttpClient cancels the connections it is still
  /// opening, even without force, so the old client is closed only once
  /// no request is pending. An explicit [close] still aborts all requests.
  void resetConnections() {
    invalidateBootstrapCache();
    if (!_ownsClient || _closed) return;
    final retired = _client;
    _client = HttpClient(context: _securityContext);
    _configureClient();
    _retiredClients.add(retired);
    _closeRetiredClient(retired);
  }

  void _closeRetiredClient(HttpClient client) {
    if (_activeRequests.containsKey(client)) return;
    if (_retiredClients.remove(client)) client.close();
  }

  void _releaseClient(HttpClient client) {
    final count = _activeRequests[client]! - 1;
    if (count > 0) {
      _activeRequests[client] = count;
    } else {
      _activeRequests.remove(client);
      _closeRetiredClient(client);
    }
  }

  void close() {
    _closed = true;
    _client.close(force: true);
    for (final retired in _retiredClients) {
      retired.close(force: true);
    }
    _retiredClients.clear();
  }

  Future<SecurityContext?> _recoverApiTlsTrust(
    Uint8List certificate,
    String hostname,
  ) {
    if (_closed) return Future.value();
    final pending = _tlsTrustRecovery;
    if (pending != null) return pending;
    final recovery = () async {
      final traceId = Zone.current[_apiTraceZoneKey] as int?;
      final timer = Stopwatch()..start();
      DiagnosticLog.record(
        area: 'api_transport',
        event: 'windows_trust_started',
        stage: 'windows_certificate_verification',
        requestId: traceId,
      );
      try {
        final anchor = await _verifyApiCertificate!(
          certificate,
          hostname,
        ).timeout(_requestTimeout);
        if (_closed || anchor == null) {
          DiagnosticLog.record(
            area: 'api_transport',
            event: 'windows_trust_rejected',
            stage: 'windows_certificate_verification',
            requestId: traceId,
            durationMs: timer.elapsedMilliseconds,
          );
          return null;
        }
        if (anchor.isEmpty || anchor.length > 65536) {
          throw const FormatException('Invalid Windows trust anchor.');
        }
        final encoded = base64Encode(anchor);
        final pem = StringBuffer('-----BEGIN CERTIFICATE-----\n');
        for (var offset = 0; offset < encoded.length; offset += 64) {
          final end = offset + 64 < encoded.length
              ? offset + 64
              : encoded.length;
          pem.writeln(encoded.substring(offset, end));
        }
        pem.writeln('-----END CERTIFICATE-----');
        // Only an anchor returned after strict Windows chain/SSL policy
        // verification is added. The rejected server certificate is never
        // trusted directly, and the next TLS handshake still checks its chain
        // and original hostname with Dart's ordinary certificate verifier.
        final refreshed = SecurityContext(withTrustedRoots: true)
          ..setTrustedCertificatesBytes(utf8.encode(pem.toString()));
        _securityContext = refreshed;
        DiagnosticLog.record(
          area: 'api_transport',
          event: 'windows_trust_completed',
          stage: 'windows_certificate_verification',
          requestId: traceId,
          durationMs: timer.elapsedMilliseconds,
        );
        return refreshed;
      } catch (error) {
        DiagnosticLog.recordFailure(
          area: 'api_transport',
          event: 'windows_trust_failed',
          stage: 'windows_certificate_verification',
          error: error,
          requestId: traceId,
          durationMs: timer.elapsedMilliseconds,
        );
        return null;
      }
    }();
    _tlsTrustRecovery = recovery;
    unawaited(
      recovery.then<void>((_) {
        if (identical(_tlsTrustRecovery, recovery)) _tlsTrustRecovery = null;
      }),
    );
    return recovery;
  }

  Future<List<InternetAddress>> _resolvedAddresses() {
    final traceId = Zone.current[_apiTraceZoneKey] as int?;
    if (_addressResolution != null &&
        _addressAge != null &&
        _addressAge!.elapsed < const Duration(seconds: 30)) {
      DiagnosticLog.record(
        area: 'api_transport',
        event: 'resolver_cache_hit',
        stage: 'native_resolution',
        requestId: traceId,
      );
      return _addressResolution!;
    }
    final generation = _addressGeneration;
    final resolving = () async {
      final timer = Stopwatch()..start();
      DiagnosticLog.record(
        area: 'api_transport',
        event: 'native_resolution_started',
        stage: 'native_resolution',
        requestId: traceId,
      );
      try {
        final values = await _resolveApiAddresses!().timeout(_requestTimeout);
        if (values.length > 16) {
          throw const FormatException('Invalid API address list.');
        }
        if (values.isEmpty && generation == _addressGeneration) {
          // Exclusive native signal: no VPN runtime exists, so normal DNS is
          // safe and login must not start a privileged service. Never cache
          // this absence across a later protection/connection operation.
          _addressAge = null;
        }
        final addresses = <InternetAddress>[];
        final seen = <String>{};
        for (final value in values) {
          final address = InternetAddress.tryParse(value);
          if (address == null) {
            throw const FormatException('Invalid API address.');
          }
          if (seen.add(address.address)) addresses.add(address);
        }
        DiagnosticLog.record(
          area: 'api_transport',
          event: 'native_resolution_completed',
          stage: 'native_resolution',
          requestId: traceId,
          durationMs: timer.elapsedMilliseconds,
          count: addresses.length,
        );
        return addresses;
      } catch (error) {
        DiagnosticLog.recordFailure(
          area: 'api_transport',
          event: 'native_resolution_failed',
          error: error,
          stage: 'native_resolution',
          requestId: traceId,
          durationMs: timer.elapsedMilliseconds,
        );
        if (generation == _addressGeneration) _forgetAddresses();
        throw ApiException._resolverFailure(error);
      }
    }();
    _addressAge = Stopwatch()..start();
    _addressResolution = resolving;
    return resolving;
  }

  Future<AuthSession> login({
    required String email,
    required String password,
  }) async {
    final response = await _request(
      'POST',
      '/v1/auth/login',
      body: {'email': email, 'password': password},
    );
    final body = await _readJsonObject(response);
    return AuthSession.fromJson(body);
  }

  /// Exchanges a one-use browser code for the same account session used by
  /// email sign-in. The request has no bearer, cookies or client secret.
  Future<AuthSession> exchangeWindowsBrowserCode({
    required String code,
    required Uri redirectUri,
    required String codeVerifier,
  }) async {
    var canonicalCode = false;
    try {
      canonicalCode =
          RegExp(r'^[A-Za-z0-9_-]{43}$').hasMatch(code) &&
          base64Url.decode('$code=').length == 32 &&
          base64Url.encode(base64Url.decode('$code=')).replaceAll('=', '') ==
              code;
    } on FormatException {
      // Retain no rejected input in the error or diagnostic record.
    }
    if (!canonicalCode ||
        RegExp(r'^[A-Za-z0-9._~-]{43,128}$').stringMatch(codeVerifier) !=
            codeVerifier ||
        redirectUri.scheme != 'http' ||
        redirectUri.host != '127.0.0.1' ||
        redirectUri.userInfo.isNotEmpty ||
        redirectUri.port < 1024 ||
        redirectUri.port > 65535 ||
        redirectUri.path != '/auth/callback' ||
        redirectUri.hasQuery ||
        redirectUri.hasFragment) {
      throw const ApiException(
        statusCode: 400,
        errorCode: 'desktop_auth_invalid_request',
      );
    }
    final response = await _request(
      'POST',
      '/v1/auth/desktop/token',
      body: {
        'client_id': BrandConfig.windowsBrowserClientId,
        'code': code,
        'redirect_uri': redirectUri.toString(),
        'code_verifier': codeVerifier,
      },
    );
    if (response.statusCode != HttpStatus.created) {
      await _readResponseBody(response);
      throw ApiException(
        statusCode: 502,
        errorCode: 'browser_auth_invalid_response',
        observedHttpStatus: response.statusCode,
      );
    }
    try {
      final body = await _readJsonObject(response);
      final expiresAt = body['expires_at'];
      if (expiresAt is! String ||
          expiresAt.length > 64 ||
          DateTime.tryParse(expiresAt) == null) {
        throw const FormatException('Invalid browser session response.');
      }
      return AuthSession.fromJson(body);
    } on FormatException {
      throw ApiException(
        statusCode: 502,
        errorCode: 'browser_auth_invalid_response',
        observedHttpStatus: response.statusCode,
      );
    } on TypeError {
      throw ApiException(
        statusCode: 502,
        errorCode: 'browser_auth_invalid_response',
        observedHttpStatus: response.statusCode,
      );
    }
  }

  Future<List<Location>> locations() async {
    final response = await _request('GET', '/v1/locations');
    final body = await _readJsonObject(response);
    return (body['locations'] as List)
        .map((item) => Location.fromJson(item as Map<String, dynamic>))
        .toList();
  }

  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    final response = await _request(
      'POST',
      '/v1/devices',
      token: token,
      body: {
        'name': name,
        'public_key': publicKey,
        'location_id': locationId,
        if (ipFamilies != null)
          'ip_families': ipFamilies.map((family) => family.apiValue).toList(),
      },
    );
    return _readWireGuardConfiguration(response, ipFamilies: ipFamilies);
  }

  /// Adds WireGuard to an existing VPN device, preserving the device's
  /// location, name and quota slot. Replaying the same key returns 200.
  Future<DeviceConfiguration> attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    List<IpFamily>? ipFamilies,
  }) async {
    final response = await _request(
      'POST',
      '/v1/devices/${Uri.encodeComponent(deviceId)}/profiles/wireguard',
      token: token,
      body: {
        'public_key': publicKey,
        if (ipFamilies != null)
          'ip_families': ipFamilies.map((family) => family.apiValue).toList(),
      },
    );
    if ((response.statusCode != HttpStatus.ok &&
            response.statusCode != HttpStatus.created) ||
        !_hasNoStore(response)) {
      await _readResponseBody(response);
      throw ApiException(
        statusCode: HttpStatus.badGateway,
        observedHttpStatus: response.statusCode,
        errorCode: 'invalid_device_configuration',
      );
    }
    return _readWireGuardConfiguration(
      response,
      expectedDeviceId: deviceId,
      ipFamilies: ipFamilies,
    );
  }

  Future<DeviceConfiguration> _readWireGuardConfiguration(
    HttpClientResponse response, {
    String? expectedDeviceId,
    List<IpFamily>? ipFamilies,
  }) async {
    try {
      final configuration = DeviceConfiguration.fromJson(
        await _readJsonObject(response),
      );
      if (expectedDeviceId != null &&
          configuration.deviceId != expectedDeviceId) {
        throw const FormatException('Appareil WireGuard inattendu.');
      }
      if (ipFamilies?.contains(IpFamily.ipv6) == true &&
          !configuration.supportsIpv6) {
        throw const FormatException('Configuration double pile absente.');
      }
      return configuration;
    } on FormatException {
      throw const ApiException(
        statusCode: 502,
        errorCode: 'invalid_device_configuration',
      );
    } on TypeError {
      throw const ApiException(
        statusCode: 502,
        errorCode: 'invalid_device_configuration',
      );
    }
  }

  Future<DeviceList> devices(String token) async {
    final response = await _request('GET', '/v1/devices', token: token);
    final body = await _readJsonObject(response);
    return DeviceList.fromJson(body);
  }

  Future<void> revokeDevice({
    required String token,
    required String deviceId,
  }) async {
    final response = await _request(
      'DELETE',
      '/v1/devices/${Uri.encodeComponent(deviceId)}',
      token: token,
    );
    await _readResponseBody(response);
  }

  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) async {
    final response = await _request(
      'POST',
      '/v1/devices/${Uri.encodeComponent(deviceId)}/location-migrations',
      token: token,
      body: {'location_id': locationId},
    );
    if (response.statusCode != HttpStatus.ok &&
        response.statusCode != HttpStatus.accepted) {
      await _readResponseBody(response);
      throw const ApiException(
        statusCode: 502,
        errorCode: 'invalid_migration_response',
      );
    }
    return _readLocationMigration(
      response,
      expectedDeviceId: deviceId,
      expectedTarget: locationId,
    );
  }

  Future<LocationMigration> getLocationMigration({
    required String token,
    required String deviceId,
    required String migrationId,
  }) async {
    final response = await _request(
      'GET',
      '/v1/devices/${Uri.encodeComponent(deviceId)}/location-migrations/${Uri.encodeComponent(migrationId)}',
      token: token,
    );
    if (response.statusCode != HttpStatus.ok) {
      await _readResponseBody(response);
      throw const ApiException(
        statusCode: 502,
        errorCode: 'invalid_migration_response',
      );
    }
    return _readLocationMigration(
      response,
      expectedDeviceId: deviceId,
      expectedMigrationId: migrationId,
    );
  }

  Future<LocationMigration> _readLocationMigration(
    HttpClientResponse response, {
    required String expectedDeviceId,
    String? expectedTarget,
    String? expectedMigrationId,
  }) async {
    if (!_hasNoStore(response)) {
      await _readResponseBody(response);
      throw const ApiException(
        statusCode: 502,
        errorCode: 'invalid_migration_response',
      );
    }
    try {
      final decoded = jsonDecode(await _readResponseBody(response));
      if (decoded is! Map<String, dynamic>) {
        throw const FormatException();
      }
      final migration = LocationMigration.fromJson(
        decoded,
        expectedDeviceId: expectedDeviceId,
        retryAfterSeconds: ApiException._retryAfter(
          _retryAfterHeader(response),
          now: _retryAfterClock(),
        ),
      );
      if ((expectedTarget != null &&
              migration.targetLocationId != expectedTarget) ||
          (expectedMigrationId != null &&
              migration.migrationId != expectedMigrationId)) {
        throw const FormatException();
      }
      return migration;
    } on FormatException {
      throw const ApiException(
        statusCode: 502,
        errorCode: 'invalid_migration_response',
      );
    } on TypeError {
      throw const ApiException(
        statusCode: 502,
        errorCode: 'invalid_migration_response',
      );
    }
  }

  Future<DeviceProfiles> deviceProfiles({
    required String token,
    required String deviceId,
  }) async {
    final response = await _request(
      'GET',
      '/v1/devices/${Uri.encodeComponent(deviceId)}/profiles',
      token: token,
    );
    final body = await _readJsonObject(response);
    if ((body.containsKey('device_id') && body['device_id'] != deviceId) ||
        body['profiles'] is! List) {
      throw const ApiException(
        statusCode: HttpStatus.badGateway,
        errorCode: 'invalid_api_response',
      );
    }
    return DeviceProfiles.fromJson(body);
  }

  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) => _openVpnActivation(
    path: '/v1/devices/${Uri.encodeComponent(deviceId)}/profiles/openvpn',
    token: token,
    csrPem: csrPem,
    expectedDeviceId: deviceId,
    ipFamilies: ipFamilies,
  );

  Future<OpenVpnActivation> renewOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) => _openVpnActivation(
    path: '/v1/devices/${Uri.encodeComponent(deviceId)}/profiles/openvpn/renew',
    token: token,
    csrPem: csrPem,
    expectedDeviceId: deviceId,
    ipFamilies: ipFamilies,
  );

  Future<void> revokeOpenVpnProfile({
    required String token,
    required String deviceId,
  }) async {
    final response = await _request(
      'DELETE',
      '/v1/devices/${Uri.encodeComponent(deviceId)}/profiles/openvpn',
      token: token,
    );
    await _readResponseBody(response);
  }

  Future<OpenVpnActivation> _openVpnActivation({
    required String path,
    required String token,
    required String csrPem,
    required String expectedDeviceId,
    List<IpFamily>? ipFamilies,
  }) async {
    final response = await _request(
      'POST',
      path,
      token: token,
      body: {
        'csr_pem': csrPem,
        if (ipFamilies != null)
          'ip_families': ipFamilies.map((family) => family.apiValue).toList(),
      },
    );
    if (response.statusCode != HttpStatus.created || !_hasNoStore(response)) {
      await _readResponseBody(response);
      throw const ApiException(
        statusCode: 502,
        errorCode: 'invalid_activation_response',
      );
    }
    final body = await _readJsonObject(response);
    try {
      final activation = OpenVpnActivation.fromJson(
        body,
        expectedDeviceId: expectedDeviceId,
      );
      if (ipFamilies?.contains(IpFamily.ipv6) == true &&
          !activation.supportsIpv6) {
        throw const FormatException('Activation double pile absente.');
      }
      return activation;
    } on FormatException {
      throw const ApiException(
        statusCode: 502,
        errorCode: 'invalid_activation_response',
      );
    } on TypeError {
      throw const ApiException(
        statusCode: 502,
        errorCode: 'invalid_activation_response',
      );
    }
  }

  /// `GET /v1/me/stealth`. Only a 404 means an API older than the stealth
  /// mode (the caller then hides it); `{"available":false}` is a normal
  /// answer.
  Future<StealthAvailability> stealthAvailability(String token) async {
    final response = await _request('GET', '/v1/me/stealth', token: token);
    return _readStealthResponse(response, StealthAvailability.fromJson);
  }

  /// `POST /v1/devices/{id}/stealth`: the stealth entries of an enrolled
  /// WireGuard device. It creates nothing and may be called again; the API
  /// only answers transports listed in [transports]. A request the API
  /// would refuse as malformed is refused here first, with its code
  /// (`invalid_stealth_request`, never repeated as it is).
  Future<StealthEntries> deviceStealthEntries({
    required String token,
    required String deviceId,
    required List<String> transports,
    required String engineVersion,
  }) async {
    if (!RegExp(r'^[A-Za-z0-9_-]{1,128}$').hasMatch(deviceId) ||
        transports.isEmpty ||
        transports.length > 8 ||
        transports.toSet().length != transports.length ||
        transports.any(
          (type) => !RegExp(r'^[a-z0-9][a-z0-9-]{0,39}$').hasMatch(type),
        ) ||
        !isEngineVersion(engineVersion)) {
      throw const ApiException(
        statusCode: HttpStatus.badRequest,
        errorCode: 'invalid_stealth_request',
      );
    }
    final response = await _request(
      'POST',
      '/v1/devices/${Uri.encodeComponent(deviceId)}/stealth',
      token: token,
      body: {'transports': transports, 'engine_version': engineVersion},
    );
    return _readStealthResponse(
      response,
      (json) => StealthEntries.fromJson(json, expectedDeviceId: deviceId),
    );
  }

  /// Both stealth routes answer 200 with `Cache-Control: no-store`; any
  /// other success, or a body of the wrong shape, is
  /// `invalid_stealth_response` and its content is never kept.
  Future<T> _readStealthResponse<T>(
    HttpClientResponse response,
    T Function(Map<String, dynamic> json) parse,
  ) async {
    if (response.statusCode != HttpStatus.ok || !_hasNoStore(response)) {
      await _readResponseBody(response);
      throw const ApiException(
        statusCode: HttpStatus.badGateway,
        errorCode: 'invalid_stealth_response',
      );
    }
    try {
      return parse(await _readJsonObject(response));
    } on FormatException {
      throw const ApiException(
        statusCode: HttpStatus.badGateway,
        errorCode: 'invalid_stealth_response',
      );
    } on TypeError {
      throw const ApiException(
        statusCode: HttpStatus.badGateway,
        errorCode: 'invalid_stealth_response',
      );
    }
  }

  /// The AmneziaWG part of `GET /v1/locations` (public): the locations
  /// whose `supported_protocols` name it, with their
  /// `protocol_capabilities.amneziawg`.
  Future<AmneziaWgCatalog> amneziaWgCatalog() async =>
      AmneziaWgCatalog.fromLocations(await locations());

  /// Creates or recovers a VPN device with its own AmneziaWG identity.
  /// The response supplies the device ID even while activation is pending.
  Future<AmneziaWgProfileAnswer> createAmneziaWgDevice({
    required String token,
    required String name,
    required String locationId,
    required String publicKey,
    required String protocolVersion,
    bool dualStack = false,
  }) => _amneziaWgProfileRequest(
    'POST',
    '/v1/devices',
    token: token,
    body: {
      'protocol': 'amneziawg',
      'name': name,
      'location_id': locationId,
      'public_key': publicKey,
      'protocol_version': protocolVersion,
      'ip_families': dualStack ? const ['ipv4', 'ipv6'] : const ['ipv4'],
    },
    expectedLocationId: locationId,
    protocolVersions: [protocolVersion],
  );

  /// `POST /v1/devices/{id}/profiles/amneziawg`: attaches (or finds again)
  /// the profile of an existing VPN device, at the device's location. With
  /// [dualStack] the profile carries IPv6 too (`["ipv4","ipv6"]`), on a
  /// location that announces it; the API adds IPv6 to an IPv4 profile of the
  /// same key, and refuses to take it away (`amneziawg_ipv6_profile_locked`).
  Future<AmneziaWgProfileAnswer> attachAmneziaWgProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    required String protocolVersion,
    bool dualStack = false,
  }) => _amneziaWgProfileRequest(
    'POST',
    '/v1/devices/${Uri.encodeComponent(deviceId)}/profiles/amneziawg',
    token: token,
    body: {
      'public_key': publicKey,
      'protocol_version': protocolVersion,
      'ip_families': dualStack ? const ['ipv4', 'ipv6'] : const ['ipv4'],
    },
    expectedDeviceId: deviceId,
    protocolVersions: [protocolVersion],
  );

  /// `GET /v1/devices/{id}/profiles/amneziawg`: the current profile and its
  /// state (`activating` until the node applied it).
  Future<AmneziaWgProfileAnswer> amneziaWgProfile({
    required String token,
    required String deviceId,
    required List<String> protocolVersions,
  }) => _amneziaWgProfileRequest(
    'GET',
    '/v1/devices/${Uri.encodeComponent(deviceId)}/profiles/amneziawg',
    token: token,
    expectedDeviceId: deviceId,
    protocolVersions: protocolVersions,
  );

  /// `DELETE /v1/devices/{id}/profiles/amneziawg`: 204, again for a profile
  /// already removed. Removing the last profile of an AmneziaWG-only device
  /// also removes the device.
  Future<void> revokeAmneziaWgProfile({
    required String token,
    required String deviceId,
  }) async {
    final response = await _request(
      'DELETE',
      '/v1/devices/${Uri.encodeComponent(deviceId)}/profiles/amneziawg',
      token: token,
    );
    await _readResponseBody(response);
    if (response.statusCode != HttpStatus.noContent) {
      throw _invalidApiResponse(response);
    }
  }

  /// The profile routes answer 200, 201 or 202 with `Cache-Control:
  /// no-store` (the profile carries the node's header protection key). Any
  /// other success, or a profile this version does not understand, is
  /// `invalid_amneziawg_profile` and its content is never kept.
  Future<AmneziaWgProfileAnswer> _amneziaWgProfileRequest(
    String method,
    String path, {
    required String token,
    Map<String, dynamic>? body,
    String? expectedDeviceId,
    String? expectedLocationId,
    required List<String> protocolVersions,
  }) async {
    final response = await _request(method, path, token: token, body: body);
    const invalid = ApiException(
      statusCode: HttpStatus.badGateway,
      errorCode: 'invalid_amneziawg_profile',
    );
    if (!const {
          HttpStatus.ok,
          HttpStatus.created,
          HttpStatus.accepted,
        }.contains(response.statusCode) ||
        !_hasNoStore(response)) {
      await _readResponseBody(response);
      throw invalid;
    }
    final retryAfter = ApiException._retryAfter(
      _retryAfterHeader(response),
      now: _retryAfterClock(),
    );
    try {
      final profile = AmneziaWgProfile.fromJson(
        await _readJsonObject(response),
        expectedDeviceId: expectedDeviceId,
        expectedLocationId: expectedLocationId,
        protocolVersions: protocolVersions,
      );
      // Poll by device ID, never by following an arbitrary response URL.
      if (response.statusCode == HttpStatus.accepted) {
        if (profile.ready) throw invalid;
        final expectedPath =
            '/v1/devices/${profile.deviceId}/profiles/amneziawg';
        final locations = response.headers[HttpHeaders.locationHeader];
        if (locations != null &&
            (locations.length != 1 || locations.single != expectedPath)) {
          throw invalid;
        }
      }
      return (profile: profile, retryAfterSeconds: retryAfter);
    } on FormatException {
      throw invalid;
    } on TypeError {
      throw invalid;
    }
  }

  // An intermediary may add its own line to a header the API already sent.
  // HttpHeaders.value refuses such a header, although the answer is valid.
  static List<String> _cacheDirectives(HttpClientResponse response) => [
    for (final line
        in response.headers[HttpHeaders.cacheControlHeader] ?? const <String>[])
      for (final directive in line.toLowerCase().split(',')) directive.trim(),
  ];

  static bool _hasNoStore(HttpClientResponse response) =>
      _cacheDirectives(response).contains('no-store');

  static String? _retryAfterHeader(HttpClientResponse response) =>
      response.headers[HttpHeaders.retryAfterHeader]?.firstOrNull;

  /// Converts a classic session ([upgrade], with its access token) or renews
  /// a renewable one (with its refresh token). Every retry of one operation
  /// sends the same [requestId].
  Future<SessionTokens> rotateSession({
    required bool upgrade,
    required String token,
    required String requestId,
  }) async {
    final response = await _request(
      'POST',
      upgrade ? '/v1/auth/session/upgrade' : '/v1/auth/session/refresh',
      token: token,
      body: {'request_id': requestId},
      retryUnauthorized: false,
    );
    try {
      return SessionTokens.fromJson(await _readJsonObject(response));
    } on FormatException {
      throw _invalidApiResponse(response);
    } on TypeError {
      throw _invalidApiResponse(response);
    }
  }

  /// Ends a renewable session with its refresh token: no body, idempotent.
  Future<void> logout(String refreshToken) async {
    // The account dialog used the API over the tunnel we just stopped.
    resetConnections();
    final response = await _request(
      'POST',
      '/v1/auth/logout',
      token: refreshToken,
      retryUnauthorized: false,
    );
    await _readResponseBody(response);
  }

  /// Sends a new confirmation e-mail. An already confirmed account also gets
  /// 204; a recent request gets 429 with the server's waiting time.
  Future<void> resendVerificationEmail(String token) async {
    final response = await _request(
      'POST',
      '/v1/auth/email/resend',
      token: token,
    );
    await _readResponseBody(response);
  }

  Future<UserProfile> me(String token) async {
    final response = await _request('GET', '/v1/me', token: token);
    try {
      return UserProfile.fromJson(await _readJsonObject(response));
    } on FormatException {
      throw _invalidApiResponse(response);
    } on TypeError {
      throw _invalidApiResponse(response);
    }
  }

  Future<DnsFilterSettings> dnsFilter(String token) async {
    final response = await _request('GET', '/v1/me/dns-filter', token: token);
    return DnsFilterSettings.fromJson(await _readJsonObject(response));
  }

  /// Idempotent. The answer has the same form as [dnsFilter].
  Future<DnsFilterSettings> setAdBlocking({
    required String token,
    required bool enabled,
  }) async {
    final response = await _request(
      'PUT',
      '/v1/me/dns-filter',
      token: token,
      body: {'ad_blocking': enabled},
    );
    return DnsFilterSettings.fromJson(await _readJsonObject(response));
  }

  Future<Subscription> subscription(String token) async {
    final response = await _request(
      'GET',
      '/v1/billing/subscription',
      token: token,
    );
    try {
      return Subscription.fromJson(await _readJsonObject(response));
    } on FormatException {
      throw const ApiException(
        statusCode: HttpStatus.badGateway,
        errorCode: 'subscription_response_invalid',
      );
    } on TypeError {
      throw const ApiException(
        statusCode: HttpStatus.badGateway,
        errorCode: 'subscription_response_invalid',
      );
    }
  }

  Future<DiagnosticReceipt> submitDiagnostic({
    required String token,
    required FrozenDiagnosticReport report,
    DiagnosticRequestCancellation? cancellation,
  }) async {
    final cancel = cancellation ?? DiagnosticRequestCancellation();
    cancel.check();
    if (token.isEmpty) {
      throw const DiagnosticsFailure('diagnostic_session_required');
    }
    try {
      final response = await _request(
        'POST',
        '/v1/diagnostics',
        token: token,
        bodyBytes: report.bytes,
        cancellation: cancel,
      );
      final body = await _readJsonObject(response, cancellation: cancel);
      cancel.check();
      return DiagnosticReceipt.fromJson(
        body,
        expectedClientId: report.reportId,
        httpStatus: response.statusCode,
      );
    } catch (_) {
      cancel.check();
      rethrow;
    } finally {
      cancel._abort = null;
    }
  }

  Future<HttpClientResponse> _request(
    String method,
    String path, {
    String? token,
    Map<String, dynamic>? body,
    Uint8List? bodyBytes,
    DiagnosticRequestCancellation? cancellation,
    String cacheControl = 'no-store',
    String? ifNoneMatch,
    bool allowNotModified = false,
    bool retryUnauthorized = true,
  }) {
    final traceId = DiagnosticLog.nextRequestId();
    final timer = Stopwatch()..start();
    final recover =
        Zone.current[_requestRecovery] as Future<bool> Function(Object)?;
    // A fixed route category identifies the operation without exposing paths,
    // query parameters, device/account identifiers or authentication data.
    final category = switch (path.split('?').first) {
      '/v1/locations' => 'locations',
      '/v1/updates/windows/latest' => 'update_manifest',
      '/v1/billing/subscription' => 'subscription',
      '/v1/auth/login' => 'login',
      '/v1/auth/desktop/token' => 'browser_auth_token',
      '/v1/me' => 'account',
      '/v1/devices' => 'devices',
      '/v1/diagnostics' => 'diagnostic_report',
      '/v1/me/stealth' => 'stealth',
      final route
          when route.startsWith('/v1/devices/') && route.endsWith('/stealth') =>
        'stealth',
      final route when route.startsWith('/v1/devices/') => 'device_operation',
      _ => 'other',
    };
    return runZoned(() async {
      DiagnosticLog.record(
        area: 'api_request',
        event: 'started',
        code: category,
        stage: 'request',
        requestId: traceId,
      );
      Future<HttpClientResponse> send(String? bearer) async {
        final client = _client;
        _activeRequests.update(client, (count) => count + 1, ifAbsent: () => 1);
        try {
          final response = await _requestImpl(
            client,
            method,
            path,
            token: bearer,
            body: body,
            bodyBytes: bodyBytes,
            cancellation: cancellation,
            cacheControl: cacheControl,
            ifNoneMatch: ifNoneMatch,
            allowNotModified: allowNotModified,
          );
          _responseClients[response] = client;
          return response;
        } catch (_) {
          _releaseClient(client);
          rethrow;
        }
      }

      try {
        HttpClientResponse response;
        try {
          try {
            response = await send(token);
          } catch (error) {
            if (recover == null || !await recover(error)) rethrow;
            response = await send(token);
          }
        } on ApiException catch (error) {
          final retryToken = retryUnauthorized
              ? retryTokenAfterUnauthorized
              : null;
          final retry =
              token != null &&
                  retryToken != null &&
                  error.isUnauthorized &&
                  error.observedHttpStatus == HttpStatus.unauthorized
              ? await retryToken(token)
              : null;
          if (retry == null) rethrow;
          response = await send(retry);
        }
        DiagnosticLog.record(
          area: 'api_request',
          event: 'headers_completed',
          stage: 'response_headers',
          requestId: traceId,
          durationMs: timer.elapsedMilliseconds,
          httpStatus: response.statusCode,
        );
        return response;
      } catch (error) {
        if (error is DiagnosticsFailure &&
            error.code == 'diagnostic_cancelled') {
          DiagnosticLog.record(
            area: 'api_request',
            event: 'cancelled',
            code: 'diagnostic_cancelled',
            stage: 'request',
            requestId: traceId,
            durationMs: timer.elapsedMilliseconds,
          );
        } else {
          DiagnosticLog.recordFailure(
            area: 'api_request',
            event: 'failed',
            error: error,
            stage: 'request',
            requestId: traceId,
            durationMs: timer.elapsedMilliseconds,
          );
        }
        rethrow;
      }
    }, zoneValues: {_apiTraceZoneKey: traceId});
  }

  Future<HttpClientResponse> _requestImpl(
    HttpClient client,
    String method,
    String path, {
    String? token,
    Map<String, dynamic>? body,
    Uint8List? bodyBytes,
    DiagnosticRequestCancellation? cancellation,
    String cacheControl = 'no-store',
    String? ifNoneMatch,
    bool allowNotModified = false,
  }) async {
    assert(body == null || bodyBytes == null);
    cancellation?.check();
    HttpClientRequest? request;
    if (cancellation != null) cancellation._abort = () => request?.abort();
    final clock = Stopwatch()..start();
    Duration remaining() {
      final value = _requestTimeout - clock.elapsed;
      if (value <= Duration.zero) throw _timeoutException();
      return value;
    }

    var openingExpired = false;
    final traceId = Zone.current[_apiTraceZoneKey] as int?;
    DiagnosticLog.record(
      area: 'api_request',
      event: 'open_started',
      stage: 'open_connection',
      requestId: traceId,
    );
    try {
      final opening = client.openUrl(method, _baseUri.resolve(path));
      // Future.timeout does not cancel openUrl. Abort a request that arrives
      // after its caller has timed out, before adding any credentials.
      unawaited(
        opening.then<void>((lateRequest) {
          if (openingExpired) lateRequest.abort();
        }, onError: (Object _, StackTrace _) {}),
      );
      final pending = opening.timeout(remaining());
      final activeRequest = await (cancellation?.wait(pending) ?? pending);
      request = activeRequest;
      cancellation?.check();
      if (method != 'GET' && path.startsWith('/v1/devices/')) {
        final guard =
            Zone.current[_deviceMutationGuard] as Future<void> Function()?;
        if (guard != null) await guard().timeout(remaining());
      }
      DiagnosticLog.record(
        area: 'api_request',
        event: 'open_completed',
        stage: 'open_connection',
        requestId: traceId,
        durationMs: clock.elapsedMilliseconds,
      );
      // API responses must never redirect a request carrying a bearer token.
      // Handle redirects as errors instead of allowing dart:io to follow them
      // automatically, including to a subdomain of the API host.
      activeRequest.followRedirects = false;
      activeRequest.headers.contentType = ContentType.json;
      activeRequest.headers.set(HttpHeaders.cacheControlHeader, cacheControl);
      if (ifNoneMatch != null) {
        activeRequest.headers.set(HttpHeaders.ifNoneMatchHeader, ifNoneMatch);
      }
      if (token != null) {
        activeRequest.headers.set(
          HttpHeaders.authorizationHeader,
          'Bearer $token',
        );
      }
      if (body != null) {
        activeRequest.write(jsonEncode(body));
      }
      if (bodyBytes != null) {
        activeRequest.contentLength = bodyBytes.length;
        activeRequest.add(bodyBytes);
      }
    } on TimeoutException {
      openingExpired = true;
      request?.abort();
      reportDispatch(sent: false);
      throw _timeoutException();
    } catch (_) {
      openingExpired = true;
      request?.abort();
      reportDispatch(sent: false);
      rethrow;
    }
    reportDispatch(sent: true);

    late final HttpClientResponse response;
    final activeRequest = request;
    DiagnosticLog.record(
      area: 'api_request',
      event: 'send_started',
      stage: 'send_request',
      requestId: traceId,
    );
    try {
      final closing = activeRequest.close().timeout(remaining());
      response = await (cancellation?.wait(closing) ?? closing);
    } on TimeoutException {
      activeRequest.abort();
      throw _timeoutException();
    } catch (_) {
      activeRequest.abort();
      rethrow;
    }
    _responseClocks[response] = clock;
    _responseRequestIds[response] = traceId;
    DiagnosticLog.record(
      area: 'api_request',
      event: 'response_received',
      stage: 'response_headers',
      requestId: traceId,
      durationMs: clock.elapsedMilliseconds,
      httpStatus: response.statusCode,
    );
    if ((response.statusCode < 200 || response.statusCode >= 300) &&
        !(allowNotModified && response.statusCode == HttpStatus.notModified)) {
      String? body;
      try {
        final reading = _readResponseBody(response, cancellation: cancellation);
        body = await (cancellation?.wait(reading) ?? reading);
      } catch (_) {
        cancellation?.check();
      }
      throw ApiException.fromResponse(
        statusCode: response.statusCode,
        body: body,
        retryAfterHeader: _retryAfterHeader(response),
        now: _retryAfterClock(),
      );
    }
    return response;
  }

  Future<Map<String, dynamic>> _readJsonObject(
    HttpClientResponse response, {
    DiagnosticRequestCancellation? cancellation,
  }) async {
    final text = await _readResponseBody(response, cancellation: cancellation);
    final timer = Stopwatch()..start();
    final traceId = _responseRequestIds[response];
    DiagnosticLog.record(
      area: 'api_request',
      event: 'json_started',
      stage: 'decode_response',
      requestId: traceId,
    );
    try {
      final result = jsonDecode(text) as Map<String, dynamic>;
      DiagnosticLog.record(
        area: 'api_request',
        event: 'json_completed',
        stage: 'decode_response',
        requestId: traceId,
        durationMs: timer.elapsedMilliseconds,
      );
      return result;
    } catch (error) {
      DiagnosticLog.recordFailure(
        area: 'api_request',
        event: 'json_failed',
        error: error,
        stage: 'decode_response',
        requestId: traceId,
        durationMs: timer.elapsedMilliseconds,
      );
      rethrow;
    }
  }

  Future<String> _readResponseBody(
    HttpClientResponse response, {
    DiagnosticRequestCancellation? cancellation,
  }) async {
    final iterator = StreamIterator<List<int>>(response);
    final bytes = BytesBuilder(copy: false);
    final clock = _responseClocks[response]!;
    final traceId = _responseRequestIds[response];
    final timer = Stopwatch()..start();
    DiagnosticLog.record(
      area: 'api_request',
      event: 'body_started',
      stage: 'read_response',
      requestId: traceId,
    );
    try {
      if (response.contentLength > _maxResponseBytes) {
        throw _responseTooLargeException();
      }
      while (true) {
        final remaining = _requestTimeout - clock.elapsed;
        if (remaining <= Duration.zero) throw _timeoutException();

        late final bool hasNext;
        try {
          final next = iterator.moveNext().timeout(remaining);
          hasNext = await (cancellation?.wait(next) ?? next);
        } on TimeoutException {
          throw _timeoutException();
        }
        if (!hasNext) break;

        final chunk = iterator.current;
        if (chunk.length > _maxResponseBytes - bytes.length) {
          throw _responseTooLargeException();
        }
        bytes.add(chunk);
      }
      final length = bytes.length;
      final text = utf8.decode(bytes.takeBytes());
      DiagnosticLog.record(
        area: 'api_request',
        event: 'body_completed',
        stage: 'read_response',
        requestId: traceId,
        durationMs: timer.elapsedMilliseconds,
        bytes: length,
      );
      return text;
    } catch (error) {
      DiagnosticLog.recordFailure(
        area: 'api_request',
        event: 'body_failed',
        error: error,
        stage: 'read_response',
        requestId: traceId,
        durationMs: timer.elapsedMilliseconds,
      );
      rethrow;
    } finally {
      try {
        await iterator.cancel();
      } finally {
        // Failed HTTP statuses consume the response inside _requestImpl,
        // so their client is released by send's catch block instead.
        final client = _responseClients[response];
        if (client != null) {
          _responseClients[response] = null;
          _releaseClient(client);
        }
      }
    }
  }

  /// A successful status whose body is not what the API promises.
  static ApiException _invalidApiResponse(HttpClientResponse response) =>
      ApiException(
        statusCode: HttpStatus.badGateway,
        observedHttpStatus: response.statusCode,
        errorCode: 'invalid_api_response',
      );

  static ApiException _timeoutException() => const ApiException(
    statusCode: HttpStatus.requestTimeout,
    errorCode: 'request_timeout',
  );

  static ApiException _responseTooLargeException() => const ApiException(
    statusCode: HttpStatus.badGateway,
    errorCode: 'response_too_large',
  );
}

/// A cancellable connection attempt. The factory returns its task immediately
/// so HttpClient's own deadline also covers native DNS resolution and TLS.
///
/// The addresses of the API are raced in the manner of Happy Eyeballs
/// (RFC 8305), as the service's own client does: an address that has not
/// completed TCP and TLS after [fallbackDelay] lets the next one start, but
/// keeps running. The first TLS session wins and the others are closed. On a
/// slow path, where every address needs longer than [fallbackDelay] but less
/// than the connection deadline, cancelling the earlier attempt instead
/// restarted from zero on each address and made every connection time out.
class _ResolvedApiConnection {
  _ResolvedApiConnection({
    required this.uri,
    required this.resolve,
    required this.context,
    required this.timeout,
    required this.fallbackDelay,
    required this.lookupHost,
    required this.isCurrentRoute,
    required this.onAddressesFailed,
    this.recoverTlsTrust,
  });

  final Uri uri;
  final Future<List<InternetAddress>> Function() resolve;
  final SecurityContext? context;
  final Duration timeout;

  /// The delay an address gets, unless it is the last one, before the next
  /// address is tried beside it: a network may accept a TCP connection it
  /// cannot carry (an IPv6 route announced without a way out), and the
  /// handshake then never gets an answer although the next address, usually
  /// the IPv4 one, would answer at once. The earlier attempt is not
  /// abandoned: on a merely slow path it may still be the first to answer.
  final Duration fallbackDelay;
  final Future<List<InternetAddress>> Function(String host) lookupHost;
  final bool Function() isCurrentRoute;

  /// Called when an address was tried without success. A connection given up
  /// before that leaves the addresses to the next one: a resolution slower
  /// than the connection timeout would otherwise never be used.
  final void Function() onAddressesFailed;
  final Future<SecurityContext?> Function(Uint8List)? recoverTlsTrust;
  bool _cancelled = false;
  final _cancellation = Completer<void>();

  /// Address attempts still running.
  final _attempts = <_AddressAttempt>{};
  Timer? _fallback;
  Socket? _socket;
  SecurityContext? _activeContext;
  bool _recoveryAttempted = false;

  /// The latest attempt, for the diagnostic of a failed connection.
  int _attemptCount = 0;
  String _stage = 'resolution';
  String? _family;

  void cancel() {
    _cancelled = true;
    if (!_cancellation.isCompleted) _cancellation.complete();
    _fallback?.cancel();
    _fallback = null;
    for (final attempt in [..._attempts]) {
      attempt.abandon();
    }
    _socket?.destroy();
  }

  void _checkCancelled() {
    if (_cancelled) throw const SocketException('API connection cancelled.');
  }

  Future<Socket> connect() async {
    final traceId = Zone.current[_apiTraceZoneKey] as int?;
    final timer = Stopwatch()..start();
    _activeContext = context;
    DiagnosticLog.record(
      area: 'api_transport',
      event: 'connection_started',
      stage: _stage,
      requestId: traceId,
      connectionId: traceId,
    );
    try {
      final addresses = await resolve();
      DiagnosticLog.record(
        area: 'api_transport',
        event: 'resolution_completed',
        stage: _stage,
        requestId: traceId,
        count: addresses.length,
        durationMs: timer.elapsedMilliseconds,
      );
      _checkCancelled();
      var candidates = <Object>[...addresses];
      if (candidates.isEmpty) {
        // An empty reply only permits system DNS on the route that the
        // service checked. A tunnel may have come up while we waited.
        void checkRoute() {
          if (!isCurrentRoute()) {
            throw const ApiException(
              statusCode: HttpStatus.serviceUnavailable,
              errorCode: 'api_resolution_unavailable',
              localErrorCode: 'api_bootstrap_unavailable',
            );
          }
        }

        checkRoute();
        // Nothing blocks DNS: the addresses of the system resolver, in its
        // order of preference, so that each one can be tried in turn. The
        // name itself is left to the socket when the lookup fails, which
        // then reports the failure as before.
        try {
          candidates = [...await lookupHost(uri.host).timeout(timeout)];
        } catch (_) {
          candidates = [];
        }
        _checkCancelled();
        checkRoute();
        if (candidates.isEmpty) candidates = [uri.host];
      }
      timer.reset();
      final socket = await _race(candidates, traceId);
      if (_cancelled) {
        socket.destroy();
        _checkCancelled();
      }
      _socket = socket;
      return socket;
    } catch (error) {
      DiagnosticLog.recordFailure(
        area: 'api_transport',
        event: 'connection_failed',
        error: error,
        stage: _stage,
        requestId: traceId,
        attempt: _attemptCount == 0 ? null : _attemptCount,
        family: _family,
        durationMs: timer.elapsedMilliseconds,
      );
      if (_attemptCount > 0) onAddressesFailed();
      rethrow;
    }
  }

  /// Starts the first address, then the next one after [fallbackDelay] or
  /// as soon as the running ones have all failed, until one completes TLS.
  /// Fails with the last error once every address has failed.
  Future<Socket> _race(List<Object> candidates, int? traceId) {
    final winner = Completer<Socket>();
    var next = 0;
    var running = 0;
    Object? lastError;
    StackTrace? lastStack;

    void settle() {
      if (winner.isCompleted || running > 0) return;
      if (next < candidates.length && !_cancelled) return;
      _fallback?.cancel();
      _fallback = null;
      winner.completeError(
        lastError ?? const SocketException('API connection unavailable.'),
        lastStack,
      );
    }

    void launch() {
      _fallback?.cancel();
      _fallback = null;
      if (winner.isCompleted || _cancelled || next >= candidates.length) {
        settle();
        return;
      }
      final address = candidates[next++];
      final attempt = _AddressAttempt();
      _attempts.add(attempt);
      running++;
      if (next < candidates.length) _fallback = Timer(fallbackDelay, launch);
      unawaited(
        _connectAddress(address, attempt, traceId)
            .then<void>(
              (socket) {
                _attempts.remove(attempt);
                if (winner.isCompleted || _cancelled) {
                  socket.destroy();
                  return;
                }
                _fallback?.cancel();
                _fallback = null;
                for (final other in [..._attempts]) {
                  other.abandon();
                }
                winner.complete(socket);
              },
              onError: (Object error, StackTrace stack) {
                _attempts.remove(attempt);
                lastError = error;
                lastStack = stack;
              },
            )
            .whenComplete(() {
              running--;
              if (winner.isCompleted) return;
              // A failed address gives way at once, not after the delay.
              if (next < candidates.length && !_cancelled) {
                launch();
              } else {
                settle();
              }
            }),
      );
    }

    launch();
    return winner.future;
  }

  /// TCP then TLS on one address, with one bounded TLS trust recovery
  /// shared by all the addresses of this connection.
  Future<Socket> _connectAddress(
    Object address,
    _AddressAttempt attempt,
    int? traceId,
  ) async {
    void check() {
      if (_cancelled || attempt.abandoned) {
        throw const SocketException('API connection cancelled.');
      }
    }

    final family = address is InternetAddress
        ? (address.type == InternetAddressType.IPv6 ? 'ipv6' : 'ipv4')
        : 'system';
    while (true) {
      final number = ++_attemptCount;
      var stage = address is InternetAddress
          ? 'tcp_connect'
          : 'system_dns_and_tcp';
      _stage = stage;
      _family = family;
      Uint8List? rejectedCertificate;
      RawSecureSocket? secured;
      final timer = Stopwatch()..start();
      try {
        check();
        DiagnosticLog.record(
          area: 'api_transport',
          event: 'tcp_started',
          stage: stage,
          requestId: traceId,
          attempt: number,
          family: family,
        );
        final task = await RawSocket.startConnect(address, uri.port);
        attempt.task = task;
        check();
        final transport = await task.socket.timeout(timeout);
        attempt.transport = transport;
        DiagnosticLog.record(
          area: 'api_transport',
          event: 'tcp_completed',
          stage: stage,
          requestId: traceId,
          attempt: number,
          family: family,
          durationMs: timer.elapsedMilliseconds,
        );
        check();
        stage = 'tls_handshake';
        _stage = stage;
        timer.reset();
        DiagnosticLog.record(
          area: 'api_transport',
          event: 'tls_started',
          stage: stage,
          requestId: traceId,
          attempt: number,
          family: family,
        );
        final handshake = RawSecureSocket.secure(
          transport,
          host: uri.host,
          context: _activeContext,
          onBadCertificate: recoverTlsTrust == null
              ? null
              : (certificate) {
                  final der = certificate.der;
                  if (der.isNotEmpty && der.length <= 65536) {
                    rejectedCertificate ??= Uint8List.fromList(der);
                  }
                  // Inspection never accepts the rejected certificate.
                  return false;
                },
        );
        // Keep the raw transport while TLS negotiates: Socket.secure would
        // detach its public TCP wrapper, making destroy() a no-op until the
        // handshake finishes. A late success must also be closed explicitly.
        unawaited(
          handshake.then<void>((secure) {
            if (_cancelled ||
                attempt.abandoned ||
                !identical(attempt.transport, transport)) {
              _closeQuietly(secure);
            }
          }, onError: (Object _, StackTrace _) {}),
        );
        secured = await handshake.timeout(timeout);
        if (PlatformFeatures.isLinux) {
          refuseCompromisedIssuer(secured.peerCertificate);
        }
        DiagnosticLog.record(
          area: 'api_transport',
          event: 'tls_completed',
          stage: stage,
          requestId: traceId,
          attempt: number,
          family: family,
          durationMs: timer.elapsedMilliseconds,
        );
        check();
        return _ApiSecureSocket(secured);
      } catch (error) {
        DiagnosticLog.recordFailure(
          area: 'api_transport',
          event: 'attempt_failed',
          error: error,
          stage: stage,
          requestId: traceId,
          attempt: number,
          family: family,
          durationMs: timer.elapsedMilliseconds,
        );
        if (secured != null) _closeQuietly(secured);
        attempt.release();
        if (!_recoveryAttempted &&
            error is TlsException &&
            DiagnosticLog.tlsFailureReason(error) ==
                'certificate_issuer_missing' &&
            rejectedCertificate != null &&
            recoverTlsTrust != null) {
          _recoveryAttempted = true;
          check();
          final refreshed = await Future.any<SecurityContext?>([
            recoverTlsTrust!(rejectedCertificate!).timeout(timeout),
            _cancellation.future.then<SecurityContext?>(
              (_) => throw const SocketException('API connection cancelled.'),
            ),
          ]);
          check();
          if (refreshed != null) {
            _activeContext = refreshed;
            DiagnosticLog.record(
              area: 'api_transport',
              event: 'tls_retry_started',
              stage: 'tls_handshake',
              requestId: traceId,
              attempt: number,
              family: family,
            );
            continue;
          }
        }
        rethrow;
      }
    }
  }

  static void _closeQuietly(RawSecureSocket socket) {
    unawaited(() async {
      try {
        await socket.close();
      } catch (_) {}
    }());
  }
}

/// The sockets of one address attempt, released when it fails, loses the
/// race or the connection is cancelled.
class _AddressAttempt {
  ConnectionTask<RawSocket>? task;
  RawSocket? transport;
  bool abandoned = false;

  void abandon() {
    abandoned = true;
    release();
  }

  void release() {
    task?.cancel();
    final raw = transport;
    transport = null;
    if (raw != null) {
      unawaited(() async {
        try {
          await raw.close();
        } catch (_) {}
      }());
    }
  }
}

/// Public Socket/IOSink adapter for RawSecureSocket. Retaining the raw TCP
/// transport lets the connection task abort even a silent TLS peer. The
/// adapter observes read pauses and writes only after native write readiness.
class _ApiSecureSocket extends Stream<Uint8List> implements SecureSocket {
  _ApiSecureSocket(this._raw) {
    _incoming = StreamController<Uint8List>(
      sync: true,
      onListen: () => _raw.readEventsEnabled = true,
      onPause: () => _raw.readEventsEnabled = false,
      onResume: () => _raw.readEventsEnabled = true,
      onCancel: destroy,
    );
    _sink = IOSink(_ApiSocketConsumer(this));
    unawaited(
      _sink.done.then<void>(
        (_) {
          if (!_done.isCompleted) _done.complete();
        },
        onError: (Object error, StackTrace stack) {
          if (!_done.isCompleted) _done.completeError(error, stack);
        },
      ),
    );
    unawaited(
      _done.future.then<void>((_) {}, onError: (Object _, StackTrace _) {}),
    );
    _raw.listen(_event, onError: _error, onDone: _remoteClosed);
    _raw.readEventsEnabled = false;
    _raw.writeEventsEnabled = false;
  }

  final RawSecureSocket _raw;
  // A persistent socket can serve later requests. Its creation identifier is
  // a connection reference, never evidence of the currently active request.
  final int? _connectionTraceId = Zone.current[_apiTraceZoneKey] as int?;
  late final StreamController<Uint8List> _incoming;
  late final IOSink _sink;
  final Completer<void> _done = Completer<void>();
  StreamIterator<List<int>>? _outgoing;
  Completer<void>? _writeReady;
  bool _destroyed = false;

  void _event(RawSocketEvent event) {
    if (_destroyed) return;
    if (event == RawSocketEvent.read) {
      while (!_destroyed && !_incoming.isClosed && !_incoming.isPaused) {
        final data = _raw.read();
        if (data == null) break;
        _incoming.add(data);
      }
    } else if (event == RawSocketEvent.write) {
      _raw.writeEventsEnabled = false;
      final ready = _writeReady;
      _writeReady = null;
      ready?.complete();
    } else if (event == RawSocketEvent.readClosed) {
      _remoteClosed();
    } else if (event == RawSocketEvent.closed) {
      destroy();
    }
  }

  void _remoteClosed() {
    if (!_incoming.isClosed) unawaited(_incoming.close());
  }

  void _error(Object error, StackTrace stack) {
    DiagnosticLog.recordFailure(
      area: 'api_transport',
      event: 'socket_failed',
      error: error,
      stage: 'socket_read',
      connectionId: _connectionTraceId,
    );
    if (!_incoming.isClosed) _incoming.addError(error, stack);
    destroy();
  }

  Future<void> _write(Stream<List<int>> stream) async {
    if (_destroyed) throw const SocketException('API socket closed.');
    final iterator = StreamIterator<List<int>>(stream);
    _outgoing = iterator;
    try {
      while (await iterator.moveNext()) {
        final data = iterator.current;
        var offset = 0;
        while (offset < data.length) {
          if (_destroyed) throw const SocketException('API socket closed.');
          offset += _raw.write(data, offset, data.length - offset);
          if (offset < data.length) {
            final ready = Completer<void>();
            _writeReady = ready;
            _raw.writeEventsEnabled = true;
            await ready.future;
          }
        }
      }
      if (_destroyed) throw const SocketException('API socket closed.');
    } catch (error) {
      DiagnosticLog.recordFailure(
        area: 'api_transport',
        event: 'socket_failed',
        error: error,
        stage: 'socket_write',
        connectionId: _connectionTraceId,
      );
      rethrow;
    } finally {
      if (identical(_outgoing, iterator)) _outgoing = null;
      await iterator.cancel();
    }
  }

  @override
  void destroy() {
    if (_destroyed) return;
    _destroyed = true;
    final ready = _writeReady;
    _writeReady = null;
    ready?.completeError(const SocketException('API socket closed.'));
    final outgoing = _outgoing;
    if (outgoing != null) {
      unawaited(() async {
        try {
          await outgoing.cancel();
        } catch (_) {}
      }());
    }
    if (!_done.isCompleted) _done.complete();
    unawaited(() async {
      try {
        await _raw.close();
      } catch (_) {}
    }());
    _remoteClosed();
  }

  @override
  StreamSubscription<Uint8List> listen(
    void Function(Uint8List)? onData, {
    Function? onError,
    void Function()? onDone,
    bool? cancelOnError,
  }) => _incoming.stream.listen(
    onData,
    onError: onError,
    onDone: onDone,
    cancelOnError: cancelOnError,
  );

  @override
  void add(List<int> data) => _sink.add(data);
  @override
  Future<void> addStream(Stream<List<int>> stream) => _sink.addStream(stream);
  @override
  void addError(Object error, [StackTrace? stackTrace]) =>
      throw UnsupportedError('Socket sinks do not support addError.');
  @override
  void write(Object? object) => _sink.write(object);
  @override
  void writeAll(Iterable<Object?> objects, [String separator = '']) =>
      _sink.writeAll(objects, separator);
  @override
  void writeln([Object? object = '']) => _sink.writeln(object);
  @override
  void writeCharCode(int charCode) => _sink.writeCharCode(charCode);
  @override
  Future<void> flush() => _sink.flush();
  @override
  Future<void> close() {
    _sink.close();
    return done;
  }

  @override
  Future<void> get done => _done.future;
  @override
  Encoding get encoding => _sink.encoding;
  @override
  set encoding(Encoding value) => _sink.encoding = value;
  @override
  InternetAddress get address => _raw.address;
  @override
  InternetAddress get remoteAddress => _raw.remoteAddress;
  @override
  int get port => _raw.port;
  @override
  int get remotePort => _raw.remotePort;
  @override
  bool setOption(SocketOption option, bool enabled) =>
      _raw.setOption(option, enabled);
  @override
  Uint8List getRawOption(RawSocketOption option) => _raw.getRawOption(option);
  @override
  void setRawOption(RawSocketOption option) => _raw.setRawOption(option);
  @override
  X509Certificate? get peerCertificate => _raw.peerCertificate;
  @override
  String? get selectedProtocol => _raw.selectedProtocol;
  // SecureSocket documents renegotiate as an unimplemented no-op. Keep that
  // contract without invoking the deprecated RawSecureSocket stub.
  @override
  @Deprecated('Not implemented')
  void renegotiate({
    bool useSessionCache = true,
    bool requestClientCertificate = false,
    bool requireClientCertificate = false,
  }) {}

  // Socket has a dart:io-private upgrade hook. This is already a secure,
  // direct connection: proxy upgrades are rejected by the factory above.
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _ApiSocketConsumer implements StreamConsumer<List<int>> {
  _ApiSocketConsumer(this.socket);
  final _ApiSecureSocket socket;
  @override
  Future<void> addStream(Stream<List<int>> stream) => socket._write(stream);
  @override
  Future<void> close() async {
    if (!socket._destroyed) socket._raw.shutdown(SocketDirection.send);
  }
}
