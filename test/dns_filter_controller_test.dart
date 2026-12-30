// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/dns_filter.dart';
import 'package:fuzevpn_linux/core/dns_filter_controller.dart';

const _off = DnsFilterSettings(adBlocking: false, available: true);
const _on = DnsFilterSettings(adBlocking: true, available: true);

void main() {
  late DnsFilterController filter;
  late Future<String?> Function() token;
  late Future<DnsFilterSettings> Function(bool?) reply;
  late Future<String?> Function(Object, String?) failure;
  late void Function() notify;
  late int epoch;
  late int reads;
  late List<bool?> requests;

  Future<void> start({bool? value, bool signedIn = true, String? blocked}) {
    final session = epoch;
    return filter.request(
      hasAccount: signedIn,
      isCurrentSession: () => session == epoch,
      blockedMessage: blocked,
      adBlocking: value,
    );
  }

  setUp(() {
    epoch = reads = 0;
    requests = [];
    token = () async => 'synthetic';
    reply = (value) async => value == true ? _on : _off;
    failure = (_, _) async => null;
    notify = () {};
    filter = DnsFilterController(
      accessToken: () {
        reads++;
        return token();
      },
      exchange: (_, value) {
        requests.add(value);
        return reply(value);
      },
      onFailure: (error, token) => failure(error, token),
      notify: () => notify(),
    );
  });

  test(
    'signed out, blocked or unchanged requests do not read a token',
    () async {
      await start(value: true);
      await start(signedIn: false);
      filter.settings = _off;
      await start(value: false);
      await start(blocked: 'blocked');
      expect(filter.settings, _off);
      expect(filter.errorMessage, 'blocked');
      expect(reads, 0);
      await start(signedIn: false);
      expect(filter.settings, isNull);
      expect(filter.errorMessage, isNull);
    },
  );

  test('a synchronous listener shares the exact pending request', () async {
    Future<void>? joined;
    notify = () {
      if (filter.isLoading) joined = start();
    };
    final first = start();
    expect(joined, same(first));
    await first;
    expect(reads, 1);
    expect(requests, [null]);
    expect(filter.isLoading, isFalse);
    expect(filter.settings, _off);
  });

  test('a failed write restores the last confirmed value', () async {
    filter.settings = _on;
    final saved = Completer<DnsFilterSettings>();
    reply = (_) => saved.future;
    final writing = start(value: false);
    expect(filter.adBlockingShown, isFalse);
    expect(filter.isSaving, isTrue);
    expect(filter.settings, _on);
    expect(start(), same(writing));
    await Future<void>.delayed(Duration.zero);
    saved.completeError(const FormatException());
    await writing;
    expect(requests, [false]);
    expect(filter.adBlockingShown, isTrue);
    expect(filter.isSaving, isFalse);
    expect(
      filter.errorMessage,
      'Le bloqueur de pub n’a pas pu être modifié. Réessayez.',
    );
  });

  test(
    'an expired session cannot send a late token or lock the next read',
    () async {
      final pending = Completer<String?>();
      token = () => pending.future;
      final first = start();
      epoch++;
      pending.complete('obsolete');
      await first;
      expect(requests, isEmpty);
      expect(filter.isLoading, isFalse);
      token = () async => 'new';
      await start();
      expect(requests, [null]);
    },
  );

  test('a stale response cannot finish a replacement request', () async {
    final previous = Completer<DnsFilterSettings>();
    final next = Completer<DnsFilterSettings>();
    reply = (_) => previous.future;
    final oldRequest = start();
    await Future<void>.delayed(Duration.zero);
    filter.clear();
    reply = (_) => next.future;
    final newRequest = start();
    previous.complete(_on);
    await oldRequest;
    expect(filter.settings, isNull);
    expect(filter.isLoading, isTrue);
    expect(start(), same(newRequest));
    next.complete(_off);
    await newRequest;
    expect(filter.settings, _off);
  });

  test(
    'a failure classified after sign-out cannot publish a message',
    () async {
      final classifying = Completer<String?>();
      final received = Completer<String?>();
      reply = (_) async => throw const FormatException();
      failure = (_, token) {
        received.complete(token);
        return classifying.future;
      };
      final loading = start();
      expect(await received.future, 'synthetic');
      epoch++;
      filter.clear();
      classifying.complete('offline');
      await loading;
      expect(filter.errorMessage, isNull);
      expect(filter.settings, isNull);
    },
  );
}
