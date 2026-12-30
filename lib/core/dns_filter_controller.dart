// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'dns_filter.dart';

/// One account's DNS filter. A read and a write share the same request slot.
/// The switch follows an edit immediately, but only a reply changes [settings].
class DnsFilterController {
  DnsFilterController({
    required this._accessToken,
    required this._exchange,
    required this._onFailure,
    required this._notify,
  });

  final Future<String?> Function() _accessToken;
  final Future<DnsFilterSettings> Function(String token, bool? adBlocking)
  _exchange;
  final Future<String?> Function(Object error, String? token) _onFailure;
  final void Function() _notify;

  DnsFilterSettings? settings;
  String? errorMessage;
  bool isLoading = false;
  bool? _requested;
  Future<void>? _pending;

  bool get isSaving => _requested != null;
  bool get adBlockingShown => _requested ?? settings?.adBlocking ?? false;

  /// Detach the former account's pending work before publishing a new profile.
  void clear() {
    _pending = null;
    _requested = null;
    settings = null;
    errorMessage = null;
    isLoading = false;
  }

  /// A null [adBlocking] reads the account's choice. [isCurrentSession] also
  /// rejects results after sign-out, disposal or a new login to the same account.
  Future<void> request({
    required bool hasAccount,
    required bool Function() isCurrentSession,
    String? blockedMessage,
    bool? adBlocking,
  }) {
    if (adBlocking != null &&
        (settings == null || adBlocking == adBlockingShown)) {
      return Future.value();
    }
    if (!hasAccount) {
      clear();
      _notify();
      return Future.value();
    }
    final running = _pending;
    if (running != null) return running;
    if (blockedMessage != null) {
      errorMessage = blockedMessage;
      _notify();
      return Future.value();
    }

    // Reserve before notifying. A listener may request a refresh immediately.
    final completion = Completer<void>();
    _pending = completion.future;
    isLoading = adBlocking == null;
    _requested = adBlocking;
    errorMessage = null;
    _notify();
    completion.complete(_run(completion.future, isCurrentSession, adBlocking));
    return completion.future;
  }

  Future<void> _run(
    Future<void> request,
    bool Function() isCurrentSession,
    bool? adBlocking,
  ) async {
    bool current() => identical(_pending, request) && isCurrentSession();
    final failure = adBlocking == null
        ? 'Le réglage du bloqueur de pub ne peut pas être chargé pour le moment. Réessayez.'
        : 'Le bloqueur de pub n’a pas pu être modifié. Réessayez.';
    String? token;
    try {
      if (!current()) return;
      token = await _accessToken();
      if (!current()) return;
      if (token == null || token.isEmpty) {
        errorMessage = failure;
        return;
      }
      final value = await _exchange(token, adBlocking);
      if (current()) settings = value;
    } catch (error) {
      if (!current()) return;
      final message = await _onFailure(error, token);
      if (current()) errorMessage = message ?? failure;
    } finally {
      // An old reply must never release the new account's request slot.
      if (identical(_pending, request)) {
        _pending = null;
        _requested = null;
        isLoading = false;
      }
      _notify();
    }
  }
}
