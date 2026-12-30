// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'models.dart';

/// One execution, including the time spent reconciling a cancelled command.
/// Only the state machine can issue, cancel or complete it.
final class VpnCommand {
  VpnCommand._(
    this.id,
    this._target,
    this.userConnect,
    this.fromLaunch,
    this._cancellable,
  );

  final int id;
  final bool userConnect;
  final bool fromLaunch;
  final bool _cancellable;
  final _completion = Completer<void>();
  Location? _target;
  Location? get target => _target;
  String? _failure;
  ({int generation, bool replaced})? _cancellation;

  Future<void> get done => _completion.future;
  bool get cancellable => _cancellable && _cancellation == null;
  String? get failure => _failure;
  ({int generation, bool replaced})? get cancellation => _cancellation;
}

/// Serializes the lifecycle of one native VPN command.
///
/// Every command owns a monotonically increasing identifier. A completion
/// from an invalidated or older command is ignored and therefore cannot
/// overwrite the state produced by a newer user action.
class VpnConnectionStateMachine {
  VpnStatus _state = VpnStatus.disconnected;
  int _generation = 0;
  int? _activeOperationId;
  VpnCommand? _running;

  /// A stop invalidates ownership immediately. Callers must still join the
  /// command until native work and observation have drained.
  VpnCommand? get running => _running;

  VpnStatus get state => _state;
  bool get isBusy => _activeOperationId != null || _running != null;
  int? get activeOperationId => _activeOperationId;

  /// Identifies the native lifecycle observed by a passive status query, even
  /// after a newer command has already finished.
  int get generation => _generation;

  int begin(VpnStatus initialState) {
    if (isBusy) {
      throw StateError('A VPN operation is already active.');
    }
    _apply(initialState);
    final operationId = ++_generation;
    _activeOperationId = operationId;
    return operationId;
  }

  VpnCommand beginCommand(
    VpnStatus initialState, {
    required Location? target,
    required bool userConnect,
    required bool fromLaunch,
    required bool cancellable,
  }) => _running = VpnCommand._(
    begin(initialState),
    target,
    userConnect,
    fromLaunch,
    cancellable,
  );

  void recordFailure(int? operationId, String? code) {
    if (operationId != null && owns(operationId)) _running?._failure = code;
  }

  void retarget(int? operationId, Location? target) {
    if (operationId != null && owns(operationId)) _running?._target = target;
  }

  /// A confirmed service stop and a superseded automatic attempt invalidate
  /// equally. The latter still needs an observation to decide whether to retry.
  bool cancelFromService(VpnCommand command, {required bool replaced}) {
    if (!identical(command, _running) || !owns(command.id)) return false;
    invalidate();
    command._cancellation = (generation: _generation, replaced: replaced);
    return true;
  }

  void finishCommand(
    VpnCommand command, {
    Object? error,
    StackTrace? stackTrace,
  }) {
    if (!identical(command, _running)) return;
    finish(command.id);
    _running = null;
    if (error == null) {
      command._completion.complete();
    } else {
      command._completion.completeError(error, stackTrace);
    }
  }

  bool owns(int? operationId) => operationId == null
      ? _activeOperationId == null
      : operationId == _activeOperationId;

  bool transition(int? operationId, VpnStatus nextState) {
    if (!owns(operationId)) return false;
    _apply(nextState);
    return true;
  }

  void finish(int operationId) {
    if (_activeOperationId == operationId) {
      _activeOperationId = null;
    }
  }

  void invalidate({VpnStatus? state}) {
    _generation++;
    _activeOperationId = null;
    _running?._failure = null;
    if (state != null) _state = state;
  }

  /// Used while restoring native state and by existing widget fixtures.
  void restore(VpnStatus state) => _state = state;

  void _apply(VpnStatus nextState) {
    if (nextState == _state) return;
    final allowed = switch (_state) {
      VpnStatus.disconnected => {
        VpnStatus.preparing,
        // Cleanup must verify native state even when the UI already says idle.
        VpnStatus.disconnecting,
        VpnStatus.connected,
        VpnStatus.blocked,
        VpnStatus.error,
      },
      VpnStatus.preparing => {
        VpnStatus.connecting,
        VpnStatus.disconnecting,
        VpnStatus.disconnected,
        VpnStatus.blocked,
        VpnStatus.error,
      },
      VpnStatus.connecting => {
        VpnStatus.connected,
        VpnStatus.disconnecting,
        VpnStatus.disconnected,
        VpnStatus.blocked,
        VpnStatus.error,
      },
      VpnStatus.connected => {
        VpnStatus.preparing,
        VpnStatus.disconnecting,
        VpnStatus.disconnected,
        VpnStatus.blocked,
        VpnStatus.error,
      },
      VpnStatus.disconnecting => {
        VpnStatus.disconnected,
        VpnStatus.connected,
        VpnStatus.blocked,
        VpnStatus.error,
      },
      VpnStatus.blocked => {
        VpnStatus.preparing,
        VpnStatus.disconnecting,
        VpnStatus.disconnected,
        VpnStatus.connected,
        VpnStatus.error,
      },
      VpnStatus.error => {
        VpnStatus.preparing,
        VpnStatus.disconnecting,
        VpnStatus.disconnected,
        VpnStatus.connected,
        VpnStatus.blocked,
      },
    };
    if (!allowed.contains(nextState)) {
      throw StateError('Invalid VPN transition: $_state -> $nextState.');
    }
    _state = nextState;
  }
}
