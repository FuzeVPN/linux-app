// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/window_bridge.dart';

// The Linux interface long-polls the service (`waitEvent`). These cover the
// sequencing it sends and the hand-over to the controller, which must never
// hold the next request back.
void main() {
  group('service event cursor', () {
    test('waits without arguments until the service numbers its events', () {
      final cursor = ServiceEventCursor();
      expect(cursor.request, isNull);
      expect(cursor.accept({'event': 'networkAvailable'}), 'networkAvailable');
      expect(cursor.request, isNull);
      expect(cursor.accept(null), isNull);
      expect(cursor.accept({'event': 'none'}), isNull);
    });

    test('names the last event received and skips one it already has', () {
      final cursor = ServiceEventCursor();
      expect(
        cursor.accept({'event': 'systemResumed', 'seq': 4, 'epoch': 'a'}),
        'systemResumed',
      );
      expect(cursor.request, {'after': 4, 'epoch': 'a'});
      // A timeout carries the current number and no event.
      expect(cursor.accept({'event': 'none', 'seq': 4, 'epoch': 'a'}), isNull);
      expect(cursor.request, {'after': 4, 'epoch': 'a'});
      expect(
        cursor.accept({'event': 'networkAvailable', 'seq': 5, 'epoch': 'a'}),
        'networkAvailable',
      );
      expect(
        cursor.accept({'event': 'networkAvailable', 'seq': 5, 'epoch': 'a'}),
        isNull,
      );
      expect(cursor.request, {'after': 5, 'epoch': 'a'});
    });

    test('starts over with a restarted service', () {
      final cursor = ServiceEventCursor()
        ..accept({'event': 'none', 'seq': 40, 'epoch': 'a'});
      expect(
        cursor.accept({'event': 'tunnelConnected', 'seq': 1, 'epoch': 'b'}),
        'tunnelConnected',
      );
      expect(cursor.request, {'after': 1, 'epoch': 'b'});
      // A service that no longer numbers its events is simply waited on.
      expect(cursor.accept({'event': 'none'}), isNull);
      expect(cursor.request, isNull);
    });
  });

  group('service event names', () {
    test('a preference written by another client is announced, this '
        'window\'s own writes are not', () {
      expect(
        serviceEventFor('preferencesChanged', false),
        ServicePreferencesEvent.changed,
      );
      expect(serviceEventFor('preferencesChanged', true), isNull);
      // Only `own: true` names this very process.
      expect(
        serviceEventFor('preferencesChanged', null),
        ServicePreferencesEvent.changed,
      );
    });

    test('tunnel and connectivity names keep their meaning', () {
      expect(
        serviceEventFor('networkAvailable', false),
        WindowsConnectivityEvent.networkAvailable,
      );
      expect(
        serviceEventFor('systemResumed', true),
        WindowsConnectivityEvent.systemResumed,
      );
      for (final name in [
        'tunnelConnected',
        'tunnelDisconnected',
        'statusChanged',
      ]) {
        expect(serviceEventFor(name, true), isNull, reason: name);
      }
      expect(
        serviceEventFor('statusChanged', false),
        ServiceTunnelEvent.reconcile,
      );
      expect(
        serviceEventFor('statusChanged', null),
        ServiceTunnelEvent.reconcile,
      );
      expect(
        serviceEventFor('tunnelConnected', false),
        ServiceTunnelEvent.connectedElsewhere,
      );
      expect(
        serviceEventFor('tunnelDisconnected', false),
        ServiceTunnelEvent.disconnectedElsewhere,
      );
      // A service predating origin tracking sends no `own`.
      expect(
        serviceEventFor('tunnelConnected', null),
        ServiceTunnelEvent.connected,
      );
      expect(
        serviceEventFor('tunnelDisconnected', null),
        ServiceTunnelEvent.disconnected,
      );
      expect(serviceEventFor('somethingNewer', false), isNull);
      expect(serviceEventFor(null, false), isNull);
    });
  });

  group('service event hand-over', () {
    test('a burst of preference writes is read once more, without waiting '
        'for a tunnel change being handled', () async {
      final delivered = <Object>[];
      final stop = Completer<void>();
      final reload = Completer<void>();
      final queue = CoalescingEventQueue<Object>((event) async {
        delivered.add(event);
        if (event == ServiceTunnelEvent.disconnectedElsewhere) {
          await stop.future;
        }
        if (event == ServicePreferencesEvent.changed && delivered.length == 2) {
          await reload.future;
        }
      });
      queue
        ..add(ServiceTunnelEvent.disconnectedElsewhere)
        // `fuzevpn` wrote several keys in a row.
        ..add(ServicePreferencesEvent.changed)
        ..add(ServicePreferencesEvent.changed)
        ..add(ServicePreferencesEvent.changed)
        ..add(ServiceTunnelEvent.connectedElsewhere);
      expect(delivered, [
        ServiceTunnelEvent.disconnectedElsewhere,
        ServicePreferencesEvent.changed,
      ]);
      reload.complete();
      await pumpEventQueue();
      // The writes that arrived during the first read are read once.
      expect(delivered, [
        ServiceTunnelEvent.disconnectedElsewhere,
        ServicePreferencesEvent.changed,
        ServicePreferencesEvent.changed,
      ]);
      stop.complete();
      await pumpEventQueue();
      expect(delivered.last, ServiceTunnelEvent.connectedElsewhere);
      expect(delivered, hasLength(4));
    });

    test('a blocked account refresh cannot delay CLI tunnel changes', () async {
      final delivered = <Object>[];
      final profile = Completer<void>();
      final stop = Completer<void>();
      final queue = CoalescingEventQueue<Object>((event) async {
        delivered.add(event);
        if (event == WindowsConnectivityEvent.networkAvailable) {
          await profile.future;
        }
        if (event == ServiceTunnelEvent.disconnectedElsewhere) {
          await stop.future;
        }
      });
      queue
        ..add(WindowsConnectivityEvent.networkAvailable)
        ..add(WindowsConnectivityEvent.systemResumed)
        ..add(WindowsConnectivityEvent.systemResumed)
        ..add(ServiceTunnelEvent.disconnectedElsewhere)
        ..add(ServiceTunnelEvent.connectedElsewhere);
      expect(delivered, [
        WindowsConnectivityEvent.networkAvailable,
        ServiceTunnelEvent.disconnectedElsewhere,
      ]);
      stop.complete();
      await pumpEventQueue();
      expect(delivered.last, ServiceTunnelEvent.connectedElsewhere);
      profile.complete();
      await pumpEventQueue();
      expect(delivered, [
        WindowsConnectivityEvent.networkAvailable,
        ServiceTunnelEvent.disconnectedElsewhere,
        ServiceTunnelEvent.connectedElsewhere,
        WindowsConnectivityEvent.systemResumed,
      ]);
    });

    test('events arriving during a handler are kept once per kind', () async {
      final delivered = <String>[];
      final gate = Completer<void>();
      final queue = CoalescingEventQueue<String>((event) async {
        delivered.add(event);
        if (delivered.length == 1) await gate.future;
      });
      queue.add('network');
      expect(delivered, ['network']);
      queue
        ..add('network')
        ..add('tunnel')
        ..add('network');
      // The first handler still runs: nothing else started.
      expect(delivered, ['network']);
      gate.complete();
      await pumpEventQueue();
      expect(delivered, ['network', 'network', 'tunnel']);
    });

    test('a failing handler does not stop the next events', () async {
      final delivered = <String>[];
      final gate = Completer<void>();
      final queue = CoalescingEventQueue<String>((event) async {
        delivered.add(event);
        if (event == 'resume') {
          await gate.future;
          throw StateError('synthetic');
        }
      });
      queue
        ..add('resume')
        ..add('network');
      gate.complete();
      await pumpEventQueue();
      expect(delivered, ['resume', 'network']);
      queue.add('tunnel');
      await pumpEventQueue();
      expect(delivered, ['resume', 'network', 'tunnel']);
    });

    test('cleared events are not handed over', () async {
      final delivered = <String>[];
      final gate = Completer<void>();
      final queue = CoalescingEventQueue<String>((event) async {
        delivered.add(event);
        if (delivered.length == 1) await gate.future;
      });
      queue
        ..add('network')
        ..add('tunnel')
        ..clear();
      gate.complete();
      await pumpEventQueue();
      expect(delivered, ['network']);
    });
  });
}
