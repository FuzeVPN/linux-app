// SPDX-License-Identifier: MPL-2.0
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/connection_state_machine.dart';
import 'package:fuzevpn_linux/core/models.dart';

void main() {
  const first = Location(
    id: 'a',
    city: 'A',
    countryCode: 'FR',
    displayName: 'A',
  );
  const next = Location(
    id: 'b',
    city: 'B',
    countryCode: 'FR',
    displayName: 'B',
  );

  VpnCommand connect(VpnConnectionStateMachine machine) => machine.beginCommand(
    VpnStatus.preparing,
    target: first,
    userConnect: true,
    fromLaunch: false,
    cancellable: true,
  );

  for (final replaced in [true, false]) {
    test(
      'service cancellation revokes ownership before completion, replaced=$replaced',
      () async {
        final machine = VpnConnectionStateMachine();
        final command = connect(machine);
        final joined = machine.running!.done;
        machine.recordFailure(command.id, 'endpoint_resolution_failed');
        machine.retarget(command.id, next);
        expect(command.failure, 'endpoint_resolution_failed');
        expect(command.target, next);

        expect(machine.cancelFromService(command, replaced: replaced), isTrue);
        final generation = machine.generation;
        expect(
          machine.cancelFromService(command, replaced: !replaced),
          isFalse,
        );
        expect(machine.generation, generation);
        expect(command.cancellation, (
          generation: generation,
          replaced: replaced,
        ));
        expect(command.cancellable, isFalse);
        expect(command.failure, isNull);
        expect(machine.owns(command.id), isFalse);
        expect(machine.isBusy, isTrue);
        expect(() => connect(machine), throwsStateError);
        expect(machine.running!.done, same(joined));
        machine.retarget(command.id, first);
        expect(command.target, next);
        machine.finishCommand(command);
        await joined;
        expect(machine.isBusy, isFalse);
        expect(machine.running, isNull);
      },
    );
  }

  test(
    'late failure, cancellation and finish cannot affect the next command',
    () async {
      final machine = VpnConnectionStateMachine();
      final old = connect(machine);
      machine.invalidate(state: VpnStatus.disconnected);
      machine.finishCommand(old);
      final current = connect(machine);
      machine.recordFailure(old.id, 'stale');
      machine.retarget(old.id, next);
      expect(machine.cancelFromService(old, replaced: false), isFalse);
      machine.finishCommand(old);
      expect(machine.owns(current.id), isTrue);
      expect(machine.running, same(current));
      expect(current.failure, isNull);
      expect(current.target, first);
      expect(current.cancellable, isTrue);
      final failed = expectLater(current.done, throwsStateError);
      machine.finishCommand(current, error: StateError('failed'));
      await failed;
      expect(machine.isBusy, isFalse);
    },
  );

  test(
    'joining a disconnect shares the command even after invalidation',
    () async {
      final machine = VpnConnectionStateMachine();
      final command = machine.beginCommand(
        VpnStatus.disconnecting,
        target: null,
        userConnect: false,
        fromLaunch: false,
        cancellable: false,
      );
      expect(command.cancellable, isFalse);
      machine.invalidate();
      expect(machine.running!.done, same(command.done));
      expect(machine.transition(null, VpnStatus.disconnected), isTrue);
      machine.finishCommand(command);
      await command.done;
      expect(machine.state, VpnStatus.disconnected);
    },
  );

  test('suit le cycle explicite de connexion et de déconnexion', () {
    final machine = VpnConnectionStateMachine();

    final connect = machine.begin(VpnStatus.preparing);
    expect(machine.transition(connect, VpnStatus.connecting), isTrue);
    expect(machine.transition(connect, VpnStatus.connected), isTrue);
    machine.finish(connect);

    final disconnect = machine.begin(VpnStatus.disconnecting);
    expect(machine.transition(disconnect, VpnStatus.disconnected), isTrue);
    machine.finish(disconnect);

    expect(machine.state, VpnStatus.disconnected);
    expect(machine.isBusy, isFalse);
  });

  test('refuse deux opérations simultanées', () {
    final machine = VpnConnectionStateMachine();
    machine.begin(VpnStatus.preparing);

    expect(() => machine.begin(VpnStatus.preparing), throwsStateError);
  });

  test('ignore la réponse tardive d’une opération invalidée', () {
    final machine = VpnConnectionStateMachine();
    final obsolete = machine.begin(VpnStatus.preparing);
    machine.invalidate(state: VpnStatus.disconnected);
    final current = machine.begin(VpnStatus.preparing);

    expect(machine.transition(obsolete, VpnStatus.connected), isFalse);
    expect(machine.state, VpnStatus.preparing);
    expect(machine.transition(current, VpnStatus.connecting), isTrue);
  });

  test('reste bloqué après un échec puis autorise la déconnexion', () {
    final machine = VpnConnectionStateMachine();
    final reconnect = machine.begin(VpnStatus.preparing);

    expect(machine.transition(reconnect, VpnStatus.connecting), isTrue);
    expect(machine.transition(reconnect, VpnStatus.blocked), isTrue);
    machine.finish(reconnect);

    final disconnect = machine.begin(VpnStatus.disconnecting);
    expect(machine.transition(disconnect, VpnStatus.disconnected), isTrue);
    machine.finish(disconnect);
    expect(machine.state, VpnStatus.disconnected);
  });
}
