// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/account_session.dart';
import 'package:fuzevpn_linux/core/api_client.dart';
import 'package:fuzevpn_linux/core/models.dart';
import 'package:fuzevpn_linux/core/session_renewal.dart';

import 'support/audit_fixtures.dart' as f;

class _OwnerApi extends f.ProbeApi {
  void Function()? onRead;
  final answer = Completer<UserProfile>();

  @override
  Future<UserProfile> me(String token) {
    meCalls++;
    onRead?.call();
    return answer.future;
  }
}

void main() {
  late _OwnerApi api;
  late AccountSession account;
  var updates = 0;
  setUp(() {
    updates = 0;
    api = _OwnerApi();
    final store = f.ProbeStore();
    final renewal = SessionRenewal(api: api, store: store);
    account = AccountSession(renewal, store, api)..bind('original');
    addTearDown(renewal.close);
    addTearDown(api.close);
  });

  Future<String?> verify() => account.verify(
    'candidate',
    verified: (_) {
      updates++;
      return 'candidate';
    },
    refused: () async => fail('unexpected session expiry'),
  );

  test(
    'a synchronous observer shares the lookup and its single effect',
    () async {
      late Future<String?> joined;
      api.onRead = () {
        api.onRead = null;
        joined = verify();
      };
      final request = verify();
      expect(joined, same(request));
      api.answer.complete(f.account);
      expect(await joined, 'candidate');
      expect(api.meCalls, 1);
      expect(updates, 1);
    },
  );

  test(
    'invalidation leaves the last confirmed token for conditional sign-out',
    () async {
      final pending = verify();
      account.advance();
      api.answer.complete(f.account);
      expect(await pending, isNull);
      expect(updates, 0);
      expect(account.token, 'original');
    },
  );

  test('a local refusal belongs only to its credential', () async {
    final request = verify();
    const failure = ApiException(
      statusCode: 401,
      errorCode: 'unauthorized',
      localErrorCode: 'broker_unavailable',
    );
    api.answer.completeError(failure);
    expect(await request, 'candidate');
    expect(account.recognizes('candidate'), isFalse);
    expect(() => account.reject('candidate'), throwsA(same(failure)));
    account.advance();
    expect(
      () => account.reject('candidate'),
      throwsA(
        isA<ApiException>().having(
          (error) => error.errorCode,
          'code',
          'session_replaced',
        ),
      ),
    );
  });
}
