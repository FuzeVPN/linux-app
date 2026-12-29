// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'api_client.dart';
import 'diagnostic_log.dart';
import 'models.dart';
import 'refusal.dart';
import 'secure_store.dart';

enum _Answer { renewed, refused, upgradeConflict, upgradeUnknown, unavailable }

typedef _Outcome = ({String? token, Object? failure});

/// Converts, renews and ends the account session as the API's session
/// renewal contract describes.
///
/// Every operation and every replacement or removal of the stored session
/// runs in one queue, so none of them overlap. A request is stored with its
/// route, presented token and request ID before it is sent and, until it is
/// answered, only that same request is sent again. A refresh token that a
/// rotation may have retired is therefore never presented with a new request
/// ID, which the server would treat as a replay and revoke the session.
class SessionRenewal {
  SessionRenewal({
    required this._api,
    required this._store,
    DateTime Function()? now,
    Duration Function()? elapsed,
    Future<void> Function(Duration delay)? wait,
    Random? random,
  }) : _now = now ?? DateTime.now,
       _elapsed = elapsed ?? monotonicClock(),
       _wait = wait ?? Future<void>.delayed,
       _random = random ?? Random.secure();

  /// Access that expires within this margin is renewed before it is used.
  static const renewalMargin = Duration(minutes: 5);
  // Waits between the attempts of one operation when the server gave no
  // Retry-After. After the last attempt, or before a longer Retry-After, the
  // request stays stored and is sent again by a later use after that time.
  static const _retryDelays = [Duration(seconds: 1), Duration(seconds: 3)];
  static const _retryPause = Duration(seconds: 10);
  static const _longestWait = Duration(seconds: 30);

  final ApiClient _api;
  final SecureStore _store;
  final DateTime Function() _now;
  final Duration Function() _elapsed;
  final Future<void> Function(Duration) _wait;
  final Random _random;

  Future<void> _queue = Future.value();
  int _running = 0;
  Future<_Outcome>? _settling;
  // Changes when the stored session is replaced or ended: retries stop.
  int _generation = 0;
  // The upgrade route is unknown or the session was converted elsewhere:
  // the classic session stays as it is in this run.
  bool _upgradeClosed = false;
  // A presented token the server refused in this run.
  String? _refused;
  // The access tokens replaced in this run. Requests still carrying one of
  // them are answered 401 and are retried once with the current one.
  final Set<String> _retired = {};
  // Only a rotation answered in this process links the retired accesses
  // to a successor. Another process can sign in to a different account.
  String? _successor;
  static const _retiredKept = 16;
  // A pair this run received that the local clock already called due on
  // arrival: a clock ahead of the server's, or a lifetime within the margin.
  // The clock never renews it again; the server's 401 does.
  String? _clockAhead;
  RetryDeadline? _retryAt;
  Object? _failure;

  /// The API gives every access token as 43 base64url characters (32 bytes)
  /// and its upgrade route refuses any other bearer. A stored token of
  /// another form is a classic session this client neither converts nor
  /// renews.
  static bool isApiToken(String value) =>
      RegExp(r'^[A-Za-z0-9_-]{43}$').hasMatch(value);

  /// The access token for an authenticated call, renewed first when it
  /// expires within [renewalMargin]. Null when no session is stored.
  Future<String?> accessToken() => _store.token().then<String?>((token) {
    // A classic token of another form is handed out as stored, without
    // delaying the caller.
    if (token == null || !isApiToken(token)) return token;
    return current(token);
  });

  /// [token], as just read from storage, once a pending request has been
  /// answered, the access renewed when due and, with [upgrade], a classic
  /// session converted. A temporary failure keeps the token in use.
  Future<String> current(String token, {bool upgrade = false}) async {
    if (!isApiToken(token)) return token;
    return (await _settle(upgrade: upgrade)).token ?? token;
  }

  /// After an account route answered [rejected] with 401: the token for a
  /// single retry when the stored session was renewed meanwhile, or when its
  /// access had expired and renewing it succeeded. A temporary renewal
  /// failure is thrown instead of the 401, so the local session is kept.
  /// Null leaves the 401 to the caller's usual handling.
  Future<String?> retryToken(String rejected) async {
    if (!isApiToken(rejected)) return null;
    final generation = _generation;
    if (!_retired.contains(rejected) && rejected != await _store.token()) {
      return null;
    }
    // The server refused this access: it is renewed without waiting for the
    // local clock, which may run behind the server's, to call it due.
    final outcome = await _serial(() {
      if (generation != _generation) throw _replaced;
      return _run(upgrade: false, expired: rejected);
    });
    if (generation != _generation) throw _replaced;
    // A failure first: a token restored by the request may itself have
    // expired, and presenting it would end the session.
    if (outcome.failure case final failure?) throw failure;
    final token = outcome.token;
    if (token == null || token == rejected) return null;
    if (!_matches(rejected, token)) throw _replaced;
    return token;
  }

  /// Stores a new classic session (sign-in).
  Future<void> save(String token) => _replace(() => _store.saveToken(token));

  /// Removes the stored session (expired or refused). With [refused], only if
  /// the store still holds the session of that token: another client may have
  /// signed in since the request it answers.
  Future<void> clear({String? refused}) => refused == null
      ? _replace(_store.clearToken)
      : _serial(() async {
          if (!isSameSession(refused, await _store.token())) return;
          _generation++;
          _resetState();
          await _store.clearToken();
        });

  /// [stored] is [token], or the one this run renewed it with.
  bool isSameSession(String token, String? stored) => _matches(token, stored);

  /// Always serialize the local clear with pending rotations. The remote
  /// request uses only the captured refresh token and cannot modify a later
  /// session, so the UI can leave that best-effort request in flight.
  /// [expectedToken] binds a confirmation to the session the user saw.
  Future<void> signOut({bool waitForServer = true, String? expectedToken}) {
    _generation++;
    return _serial(() async {
      String? token;
      SessionTokens? pair;
      try {
        token = await _store.token();
        if (token != null && isApiToken(token)) {
          pair = (await _store.renewableSession())?.tokens;
        }
      } catch (_) {
        if (expectedToken != null) rethrow;
      }
      if (expectedToken != null && !_matches(expectedToken, token)) {
        throw _replaced;
      }
      // The CLI can also replace the session between the two reads. Never
      // revoke a refresh token unrelated to the access we checked.
      if (pair != null && pair.accessToken != token) throw _replaced;
      if (pair != null) {
        try {
          final ending = _api.logout(pair.refreshToken);
          if (waitForServer) {
            await ending;
          } else {
            ending.ignore();
          }
        } catch (_) {
          // The local session ends whatever happened on the server.
        }
      }
      if (expectedToken != null && token != await _store.token()) {
        throw _replaced;
      }
      _resetState();
      await _store.clearToken();
    });
  }

  /// Stops retrying (the controller is disposed).
  void close() => _generation++;

  Future<void> _replace(Future<void> Function() change) {
    _generation++;
    return _serial(() {
      _resetState();
      return change();
    });
  }

  void _resetState() {
    _refused = null;
    _retired.clear();
    _successor = null;
    _clockAhead = null;
    _retryAt = null;
    _failure = null;
  }

  // A different session is not an HTTP 401. Propagating the original
  // unauthorized response could expire the new account.
  static const _replaced = ApiException(
    statusCode: HttpStatus.conflict,
    errorCode: 'session_replaced',
  );

  bool _matches(String expected, String? current) =>
      expected == current ||
      (current != null && current == _successor && _retired.contains(expected));

  // Runs at once when nothing else runs, else after everything queued.
  Future<T> _serial<T>(Future<T> Function() operation) {
    Future<T> run() async {
      try {
        return await operation();
      } finally {
        _running--;
      }
    }

    final result = _running++ == 0 ? run() : _queue.then((_) => run());
    _queue = result.then<void>((_) {}, onError: (Object _) {});
    return result;
  }

  // Concurrent callers share one operation. A conversion is queued on its own.
  Future<_Outcome> _settle({required bool upgrade}) {
    if (upgrade) return _serial(() => _run(upgrade: true));
    return _settling ??= _serial(
      () => _run(upgrade: false),
    ).whenComplete(() => _settling = null);
  }

  /// [expired]: an access token the server refused, renewed even when the
  /// local clock does not call it due, if it is still the stored one.
  Future<_Outcome> _run({required bool upgrade, String? expired}) async {
    final generation = _generation;
    var session = await _store.renewableSession();
    final classic = session == null ? await _store.token() : null;
    if (expired != null &&
        !_matches(expired, session?.accessToken ?? classic)) {
      throw _replaced;
    }
    Object? failure;
    // A pending request found in storage may restore an access that has
    // expired since: then, and only then, one new request follows at once.
    // A fresh request is never followed by another, so that a clock running
    // ahead cannot rotate twice and retire tokens still in use. Nor is its
    // answer renewed by that clock in a later use ([_clockAhead]).
    final rotations = session?.pending != null ? 2 : 1;
    for (
      var rotation = 0;
      rotation < rotations && generation == _generation;
      rotation++
    ) {
      final tokens = session?.tokens;
      var pending = session?.pending;
      // A request found in storage may have been committed long ago: only
      // the answer to one made now dates the pair it carries.
      final fresh = pending == null;
      if (pending == null) {
        if (tokens != null) {
          final refused = rotation == 0 && tokens.accessToken == expired;
          if ((!_due(tokens) && !refused) || tokens.refreshToken == _refused) {
            break;
          }
          pending = PendingSessionRequest(
            upgrade: false,
            token: tokens.refreshToken,
            requestId: _requestId(),
          );
        } else {
          if (!upgrade ||
              classic == null ||
              !isApiToken(classic) ||
              _upgradeClosed ||
              classic == _refused) {
            break;
          }
          pending = PendingSessionRequest(
            upgrade: true,
            token: classic,
            requestId: _requestId(),
          );
        }
        final next = RenewableSession(tokens: tokens, pending: pending);
        // Stored before it is sent: the server may commit it and its answer
        // be lost, and only this same request can then recover the result.
        // Unstored, it is not sent, and the session in use stays as it is.
        try {
          await _store.saveRenewableSession(next);
        } catch (error) {
          failure = error;
          break;
        }
        session = next;
      } else if (pending.token == _refused) {
        break;
      }
      final (answer, renewed) = await _send(pending, generation);
      if (answer != _Answer.unavailable) {
        // The CLI can replace the record while the network operation is in
        // flight. Its new sign-in must survive both a delayed refresh and a
        // sign-out queued behind that refresh.
        final latest = await _store.renewableSession();
        final recorded = latest?.pending;
        if (recorded == null ||
            recorded.requestId != pending.requestId ||
            recorded.token != pending.token ||
            recorded.upgrade != pending.upgrade) {
          if (latest != null &&
              recorded == null &&
              latest.accessToken != session!.accessToken &&
              (answer == _Answer.refused ||
                  answer == _Answer.upgradeConflict ||
                  latest.accessToken == renewed?.accessToken)) {
            // Another instance settled it. Only an identical response
            // proves that this is a rotation of the original session.
            if (latest.accessToken == renewed?.accessToken) {
              _retire(session.accessToken, latest.accessToken);
            } else {
              _retired.clear();
              _successor = null;
              if (expired != null) throw _replaced;
            }
            session = latest;
            continue;
          }
          throw _replaced;
        }
      }
      if (answer == _Answer.renewed) {
        final previous = session!.accessToken;
        session = RenewableSession(tokens: renewed);
        if (fresh && renewed != null && _dueByClock(renewed.expiresAt)) {
          // Just issued, and already due by this clock.
          _clockAhead = renewed.accessToken;
          unawaited(
            DiagnosticLog.record(area: 'account', event: 'session_clock_ahead'),
          );
        } else {
          _clockAhead = null;
        }
        // One replacement stores the pair and drops the answered request.
        await _store.saveRenewableSession(session);
        _retire(previous, renewed!.accessToken);
      } else if (answer == _Answer.refused) {
        // Sign-in again follows from the 401 of the next account call.
        _refused = pending.token;
        break;
      } else if (answer == _Answer.upgradeConflict ||
          answer == _Answer.upgradeUnknown) {
        // Converted elsewhere or the server does not know the contract yet.
        _upgradeClosed = true;
        await _store.clearRenewableSession();
        session = null;
      } else {
        // The request stays stored, to be sent again as it is.
        failure = _failure;
        break;
      }
    }
    return (token: session?.accessToken ?? classic, failure: failure);
  }

  Future<(_Answer, SessionTokens?)> _send(
    PendingSessionRequest pending,
    int generation,
  ) async {
    if (_retryAt case final retryAt? when !retryAt.passed) {
      return (_Answer.unavailable, null);
    }
    for (
      var attempt = 0;
      attempt == 0 || generation == _generation;
      attempt++
    ) {
      Duration? retryAfter;
      try {
        final tokens = await _api.rotateSession(
          upgrade: pending.upgrade,
          token: pending.token,
          requestId: pending.requestId,
        );
        _retryAt = null;
        _failure = null;
        return (_Answer.renewed, tokens);
      } on ApiException catch (error) {
        final status = error.observedHttpStatus;
        if (error.isUnauthorized && status == HttpStatus.unauthorized) {
          return (_Answer.refused, null);
        }
        if (pending.upgrade &&
            status == HttpStatus.notFound &&
            !error.unreadableBody) {
          return (_Answer.upgradeUnknown, null);
        }
        if (pending.upgrade &&
            status == HttpStatus.conflict &&
            error.errorCode == 'session_upgrade_conflict') {
          return (_Answer.upgradeConflict, null);
        }
        // 409 session_transition, 429, 5xx, an invalid answer or a local
        // failure: the request may or may not have been committed.
        _failure = error;
        if (error.retryAfterSeconds case final seconds?) {
          retryAfter = Duration(seconds: seconds);
        }
      } catch (error) {
        // A lost answer or an unreachable server.
        _failure = error;
      }
      final delay =
          retryAfter ??
          (attempt < _retryDelays.length ? _retryDelays[attempt] : _retryPause);
      if (attempt == _retryDelays.length || delay > _longestWait) {
        _retryAt = RetryDeadline(delay, now: _now, elapsed: _elapsed);
        break;
      }
      await _wait(delay);
    }
    return (_Answer.unavailable, null);
  }

  // The local clock decides, except for a pair it already called due when
  // this run received it: every use would otherwise rotate again, each
  // rotation retiring a token that requests in flight still carry.
  bool _due(SessionTokens tokens) =>
      tokens.accessToken != _clockAhead && _dueByClock(tokens.expiresAt);

  bool _dueByClock(DateTime expiresAt) =>
      !_now().isBefore(expiresAt.subtract(renewalMargin));

  void _retire(String accessToken, String successor) {
    if (_successor != accessToken) _retired.clear();
    _successor = successor;
    _retired.add(accessToken);
    if (_retired.length > _retiredKept) _retired.remove(_retired.first);
  }

  String _requestId() => base64Url
      .encode(List<int>.generate(32, (_) => _random.nextInt(256)))
      .replaceAll('=', '');
}
