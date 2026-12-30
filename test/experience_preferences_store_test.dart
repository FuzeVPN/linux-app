// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/experience_preferences.dart';
import 'package:fuzevpn_linux/core/secure_store.dart';

class _Store extends SecureStore {
  List<String> favorites = ['saved'];
  List<String> recent = ['a', 'b', 'c', 'd', 'e'];
  bool unavailable = false;
  Future<List<String>>? nextFavorites;
  Future<List<String>>? nextRecent;
  int historyWrites = 0;

  @override
  Future<List<String>> favoriteLocationIds() async {
    if (unavailable) throw StateError('unavailable');
    final pending = nextFavorites;
    nextFavorites = null;
    return pending ?? [...favorites];
  }

  @override
  Future<List<String>> recentLocationIds() async {
    if (unavailable) throw StateError('unavailable');
    final pending = nextRecent;
    nextRecent = null;
    return pending ?? [...recent];
  }

  @override
  Future<void> saveFavoriteLocationIds(Iterable<String> values) async {
    favorites = values.toList();
  }

  @override
  Future<void> saveRecentLocationIds(Iterable<String> values) async {
    historyWrites++;
    recent = values.toList();
  }
}

void main() {
  late _Store store;
  late ExperiencePreferences preferences;
  final reads = <String>[];
  final pending = <int>[];
  void Function()? listener;
  var disposed = false;

  setUp(() {
    store = _Store();
    reads.clear();
    pending.clear();
    listener = null;
    disposed = false;
    preferences = ExperiencePreferences(
      store: store,
      isDisposed: () => disposed,
      onChanged: () {
        pending.add(preferences.pendingWrites);
        listener?.call();
      },
      load: (action, {required stage, onFailure}) async {
        reads.add(stage);
        try {
          return await action;
        } catch (_) {
          onFailure?.call();
          return null;
        }
      },
    );
  });

  test('startup starts both reads without waiting for favorites', () async {
    final gate = Completer<List<String>>();
    store.nextFavorites = gate.future;
    final loading = preferences.loadLocations();
    expect(reads, ['preferences_favorites', 'preferences_recent_locations']);
    gate.complete(['one', 'one', 'two']);
    await loading;
    expect(preferences.favorites, {'one', 'two'});
    expect(preferences.recent, store.recent);
    expect(preferences.readsPending, isFalse);
  });

  test(
    'writes serialize across preferences, independently of history',
    () async {
      await preferences.loadLocations();
      final gate = Completer<void>();
      final first = preferences.persist(() => gate.future, () {}, 'failed');
      final second = preferences.toggleFavorite('next');
      final third = preferences.toggleFavorite('saved');
      expect(preferences.pendingWrites, 3);
      await preferences.recordRecent('latest');
      expect(store.recent.first, 'latest');
      expect(store.favorites, ['saved']);
      gate.complete();
      await preferences.writes;
      expect(await Future.wait([first, second, third]), [true, true, true]);
      expect(preferences.favorites, {'next'});
      expect(store.favorites, ['next']);
      expect(pending.first, 1);
      expect(pending.last, 0);
    },
  );

  test(
    'a synchronous listener queues its change after the first one',
    () async {
      await preferences.loadLocations();
      late Future<bool> second;
      listener = () {
        listener = null;
        second = preferences.toggleFavorite('second');
      };
      final first = preferences.toggleFavorite('first');
      expect(await Future.wait([first, second]), [true, true]);
      expect(store.favorites, ['saved', 'first', 'second']);
    },
  );

  test('a late retry cannot roll back a successful favorite change', () async {
    store.unavailable = true;
    await preferences.loadLocations();
    expect(await preferences.toggleFavorite('next'), isFalse);
    expect(preferences.writeError, isNotNull);
    expect(store.favorites, ['saved']);
    store.unavailable = false;
    final gate = Completer<List<String>>();
    store.nextFavorites = gate.future;
    final retry = preferences.retryLocations();
    expect(await preferences.toggleFavorite('next'), isTrue);
    gate.complete(['saved']);
    await retry;
    expect(preferences.writeError, isNull);
    expect(preferences.favorites, {'saved', 'next'});
    expect(preferences.readsPending, isFalse);
    expect(store.historyWrites, 0);
  });

  test(
    'unreadable history is preserved and merged before replacement',
    () async {
      store.unavailable = true;
      await preferences.loadLocations();
      await preferences.recordRecent('new');
      expect(store.historyWrites, 0);
      expect(preferences.recentReadPending, isTrue);
      store.unavailable = false;
      await preferences.retryRecentForSelection(() => false);
      expect(preferences.recentReadPending, isTrue);
      final stale = Completer<List<String>>();
      store.nextRecent = stale.future;
      final retry = preferences.retryRecentForSelection(() => true);
      await preferences.recordRecent('b');
      expect(store.recent, ['b', 'new', 'a', 'c', 'd']);
      stale.complete(['obsolete']);
      await retry;
      expect(preferences.recentReadPending, isFalse);
      expect(preferences.recent, store.recent);
    },
  );

  test('a completed write cannot publish state after disposal', () async {
    final gate = Completer<void>();
    var committed = false;
    final saving = preferences.persist(
      () => gate.future,
      () => committed = true,
      'failed',
    );
    disposed = true;
    gate.complete();
    expect(await saving, isFalse);
    expect(preferences.pendingWrites, 0);
    expect(committed, isFalse);
    expect(pending, [1]);
  });
}
