// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/browser_auth.dart';
import 'package:fuzevpn_linux/core/browser_sign_in.dart';
import 'package:fuzevpn_linux/core/models.dart';

class _Listener extends BrowserAuth {
  final bound = Completer<BrowserAuthAttempt>();

  @override
  Future<BrowserAuthAttempt> start() => bound.future;
}

class _Attempt implements BrowserAuthAttempt {
  final result = Completer<String>();
  final disposed = Completer<void>();

  @override
  final redirectUri = Uri.parse('http://127.0.0.1:49152/auth/callback');
  @override
  final codeVerifier = 'synthetic-proof';
  @override
  final codeChallenge = 'synthetic-challenge';
  @override
  final state = 'synthetic-state';
  @override
  Uri authorizationUri(Uri endpoint, String clientId) =>
      endpoint.replace(queryParameters: {'state': state});
  @override
  Future<String> get callback => result.future;
  @override
  Future<void> cancel() async {}
  @override
  Future<void> dispose() async => disposed.complete();
}

class _Fixture {
  final listener = _Listener();
  final attempt = _Attempt();
  final statuses = <BrowserSignInStatus>[];
  final launches = <Uri>[];
  final waiting = Completer<void>();
  final exchange = Completer<AuthSession>();
  final exchanging = Completer<void>();
  int shown = 0;
  Future<bool> Function(Uri)? launch;
  BrowserSignInStatus? cancelAt;

  late final BrowserSignIn flow = BrowserSignIn(
    auth: listener,
    launch: (url) async {
      launches.add(url);
      return launch?.call(url) ?? true;
    },
    exchange: ({required code, required redirectUri, required codeVerifier}) {
      expect(code, 'synthetic-code');
      expect(redirectUri, attempt.redirectUri);
      expect(codeVerifier, attempt.codeVerifier);
      exchanging.complete();
      return exchange.future;
    },
    showWindow: () async => shown++,
    onStatus: (status) {
      statuses.add(status);
      if (status == BrowserSignInStatus.waitingForBrowser) waiting.complete();
      if (status == cancelAt) flow.cancel();
    },
  );

  Future<AuthSession> start() => flow.authenticate(BrowserAuthPageTexts.french);
}

void main() {
  test(
    'a late listener is closed even after cancellation and disposal',
    () async {
      final f = _Fixture();
      final result = f.start();
      expect(f.flow.cancel(), isTrue);
      expect(f.flow.cancel(), isFalse);
      await expectLater(result, throwsA(same(BrowserAuthException.canceled)));
      await f.flow.dispose();
      f.listener.bound.complete(f.attempt);
      await f.attempt.disposed.future;
      expect(f.launches, isEmpty);
      expect(f.statuses.last, BrowserSignInStatus.idle);
    },
  );

  test(
    'only a reopen that finishes while waiting reports its result',
    () async {
      final f = _Fixture();
      f.listener.bound.complete(f.attempt);
      final result = f.start();
      await f.waiting.future;
      final reported = <bool>[];
      f.launch = (_) async => false;
      expect(await f.flow.reopen(reported.add), isFalse);
      final pending = Completer<bool>();
      f.launch = (_) => pending.future;
      final reopening = f.flow.reopen(reported.add);
      f.attempt.result.complete('synthetic-code');
      await f.exchanging.future;
      expect(f.flow.stage, 'browser_auth_exchange');
      pending.complete(true);
      expect(await reopening, isFalse);
      expect(await f.flow.reopen(reported.add), isFalse);
      expect(reported, [false]);
      expect(f.launches, hasLength(3));
      expect(f.launches.toSet(), hasLength(1));
      const session = AuthSession(accessToken: 'synthetic');
      f.exchange.complete(session);
      expect(await result, same(session));
      expect(f.shown, 1);
      await f.flow.dispose();
      expect(f.statuses, [
        BrowserSignInStatus.openingBrowser,
        BrowserSignInStatus.waitingForBrowser,
        BrowserSignInStatus.completingSignIn,
        BrowserSignInStatus.idle,
      ]);
    },
  );

  test('a status listener can cancel before exchanging the code', () async {
    final f = _Fixture()..cancelAt = BrowserSignInStatus.completingSignIn;
    f.listener.bound.complete(f.attempt);
    final result = f.start();
    await f.waiting.future;
    f.attempt.result.complete('synthetic-code');
    await expectLater(result, throwsA(same(BrowserAuthException.canceled)));
    expect(f.exchanging.isCompleted, isFalse);
    expect(f.shown, 0);
    await f.flow.dispose();
  });
}
