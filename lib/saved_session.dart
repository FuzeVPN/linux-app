// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

/// Restore and revalidate the saved account, including changes made by the CLI.
extension _SavedSession on AppController {
  void _acceptVerifiedProfile(UserProfile account, String token) {
    if (profile != null && profile!.userId != account.userId) {
      // Never publish the new user with rows or a move of the previous one,
      // even if the device catalogue request later fails.
      _cancelAutomaticReconnect();
      _clearLocationMigrationState();
      _resetDeviceCatalogue(loading: true);
      devicesReachable = false;
      devicesReachability = ApiReachability.unknown;
    }
    profile = account;
    _account.bind(token);
    _resetSavedSessionVerification();
    _bindDiagnosticSession();
  }

  void _prepareVerifiedAccount(String token) {
    unawaited(_safe(_sessions.current(token, upgrade: true)));
    unawaited(refreshStealthAvailability());
    _prepareProtocolsIfPossible();
  }

  void _resetSavedSessionVerification() {
    _sessionValidationPending = false;
    _sessionStorageUnavailable = false;
    _savedSessionVerificationErrorMessage = null;
    _cancelSavedSessionVerificationRetry();
  }

  Future<void> _loadProfile(String? token, {int? expectedSessionEpoch}) async {
    final sessionEpoch = expectedSessionEpoch ?? _sessionEpoch;
    if (!_isCurrentSessionEpoch(sessionEpoch)) return;
    final clock = Stopwatch()..start();
    if (token == null) {
      _traceControllerPhase(
        'account',
        'session_validation',
        'skipped',
        code: 'no_saved_session',
      );
      return;
    }
    _traceControllerPhase('account', 'session_validation', 'begin');
    bool superseded() {
      if (_isCurrentSessionEpoch(sessionEpoch)) return false;
      _traceControllerPhase(
        'account',
        'session_validation',
        'discarded',
        code: 'superseded',
        durationMs: clock.elapsedMilliseconds,
      );
      return true;
    }

    var sessionToken = token;
    try {
      // A pending request is resumed, a classic session converted and a
      // renewable one renewed when due before the saved session is checked.
      sessionToken = await _sessions.current(token, upgrade: true);
      if (superseded()) return;
      final loaded = await _api.me(sessionToken);
      if (superseded()) return;
      _acceptVerifiedProfile(loaded, sessionToken);
      _traceSavedSessionVerification(
        'saved_session_verification_succeeded',
        durationMs: clock.elapsedMilliseconds,
      );
      _notifyIfActive();
      // Whether the account is offered the Stealth mode (only read when the
      // service has an engine).
      unawaited(refreshStealthAvailability());
    } catch (error) {
      if (superseded()) return;
      if (error is ApiException && error.rejectsSession) {
        _resetSavedSessionVerification();
        _traceSavedSessionVerification(
          'saved_session_verification_rejected',
          error: error,
          durationMs: clock.elapsedMilliseconds,
        );
        if (PlatformFeatures.isLinux) {
          final stored = await _safe(_store.token());
          if (!_isCurrentSessionEpoch(sessionEpoch)) return;
          if (stored != null &&
              !_sessions.isSameSession(sessionToken, stored)) {
            // `fuzevpn login` ended meanwhile: its session is the one to check.
            await _loadProfile(stored, expectedSessionEpoch: sessionEpoch);
            return;
          }
        }
        await _clearRejectedSavedSessionToken(sessionEpoch, sessionToken);
        return;
      }

      // Transport failures leave the credential on disk and unverified.
      _sessionValidationPending = true;
      final connectivity = await _classifyApiFailure(error);
      if (superseded()) return;
      _savedSessionVerificationErrorMessage =
          _connectivityMessage(connectivity) ?? _verificationMessage(error);
      _traceSavedSessionVerification(
        'saved_session_verification_pending',
        code: error is ApiException ? error.diagnosticErrorCode : null,
        error: error,
        durationMs: clock.elapsedMilliseconds,
      );
    }
  }

  String _verificationMessage(Object error) {
    if (error is ApiException) {
      final local = _localApiFailureMessage(error);
      if (local != null) return local;
    }
    return switch (error) {
      ApiException(
        errorCode: 'api_resolution_unavailable' || 'request_timeout',
      ) ||
      SocketException() ||
      HttpException() ||
      HandshakeException() ||
      TimeoutException() => AppController._apiUnreachableMessage,
      _ => AppController._signInUnavailable,
    };
  }

  Future<void> _clearRejectedSavedSessionToken(
    int expectedEpoch,
    String token,
  ) async {
    if (_disposed ||
        _isSigningOut ||
        _isExpiringSession ||
        expectedEpoch != _sessionEpoch) {
      return;
    }
    // Keep the rejected credential's cleanup in the same exclusion window as
    // account expiry. A newer login must never be erased by an older deletion.
    _isExpiringSession = true;
    try {
      await _sessions.clear(refused: PlatformFeatures.isLinux ? token : null);
    } catch (_) {
      if (!_disposed && expectedEpoch == _sessionEpoch) {
        errorMessage =
            'La session enregistrée n’a pas pu être effacée. Réessayez la déconnexion du compte.';
      }
    } finally {
      _isExpiringSession = false;
    }
  }

  /// The token of every authenticated API call: a renewable session is
  /// renewed first when its access expires within five minutes.
  ///
  /// On Linux `fuzevpn login` and its renewals write the same per-account
  /// storage. A stored token that neither [profile] was confirmed with nor
  /// this window renewed is checked with /me before an account call uses it:
  /// the same account keeps going, another account replaces the profile (the
  /// call that found it gets no token and stops). Without an answer the token
  /// is returned [_isUnconfirmed].
  Future<String?> _accessToken({bool renew = true}) async {
    Future<String?> read() => renew ? _sessions.accessToken() : _store.token();
    final epoch = _sessionEpoch;
    var token = await read();
    if (_disposed || epoch != _sessionEpoch) return null;
    final account = profile;
    final known = _profileSessionToken;
    if (PlatformFeatures.isLinux &&
        token == null &&
        known != null &&
        account != null &&
        !_isSigningOut &&
        !_isExpiringSession &&
        !_account.writing) {
      // The CLI can replace one session record with another. Confirm an
      // absence independently; a storage exception is never a sign-out.
      token = await read();
      if (!_isCurrentSession(epoch, account.userId) ||
          known != _profileSessionToken ||
          _account.writing) {
        return null;
      }
      if (token == null) {
        await _expireLocalSession(externallyEnded: true);
        return null;
      }
    }
    if (!PlatformFeatures.isLinux ||
        token == null ||
        account == null ||
        known == null) {
      return token;
    }
    if (_account.acceptStored(token)) return token;
    return _confirmSessionAccount(token, account);
  }

  /// Linux: /me has not said yet whose session [token] is. No account call may
  /// carry it under the profile on screen. A token that this window renewed
  /// since it was read stays confirmed.
  bool _isUnconfirmed(String token) =>
      _sharedDeviceBinding && !_account.recognizes(token);

  void _requireConfirmed(String token) {
    if (_isUnconfirmed(token)) _account.reject(token);
  }

  Future<String?> _confirmSessionAccount(String token, UserProfile account) {
    final epoch = _sessionEpoch;
    bool current() => _isCurrentSession(epoch, account.userId);
    return _account.verify(
      token,
      verified: (owner) {
        if (!current()) return null;
        if (owner.userId == account.userId) {
          profile = owner;
          _account.bind(token);
          _notifyIfActive();
          _prepareProtocolsIfPossible();
          return token;
        }
        _traceControllerPhase(
          'account',
          'session_validation',
          'discarded',
          code: 'superseded',
        );
        // Adoption invalidates the old epoch before its first await. Its own
        // account requests must not have to wait for this check.
        unawaited(_adoptReplacedSession(token, owner));
        return null;
      },
      refused: () async {
        if (!current()) return;
        await _safe<void>(
          _expireLocalSession(connectionRequest: true, refused: token),
        );
      },
    );
  }

  /// Another FuzeVPN account's session was stored meanwhile (`fuzevpn
  /// login`): what belonged to the previous account is dropped as at expiry,
  /// without erasing the new session. Publish the profile confirmed by /me
  /// in the same frame. Even one frame without a profile would open the
  /// mandatory sign-in dialog while the new account is already signed in.
  /// The VPN itself is left as it is; the next connection binds the service
  /// identity to the new account.
  Future<void> _adoptReplacedSession(String token, UserProfile owner) async {
    final epoch = _detachAccount(purge: false);
    _acceptVerifiedProfile(owner, token);
    _notifyIfActive();
    // The stored binding may be the previous account's device: the new
    // account's device list forgets it.
    final binding = await _safe<String?>(_store.currentDeviceId());
    if (!_isCurrentSession(epoch, owner.userId)) return;
    currentDeviceId = binding;
    await refreshDevices();
    if (!_isCurrentSession(epoch, owner.userId)) return;
    _prepareVerifiedAccount(token);
  }

  Future<void> _renewAndConfirmSession() async {
    final epoch = _sessionEpoch;
    final token = await _accessToken();
    final account = profile;
    if (!PlatformFeatures.isLinux ||
        token == null ||
        account == null ||
        account.emailVerified ||
        _isUnconfirmed(token) ||
        !_isCurrentSession(epoch, account.userId)) {
      return;
    }
    // The address may have been confirmed since.
    await _confirmSessionAccount(token, account);
  }

  /// Linux: `fuzevpn login` may have stored a session since this window found
  /// none. It is verified like one found at startup.
  Future<void> _takeStoredSession() async {
    bool mayTake() =>
        PlatformFeatures.isLinux &&
        profile == null &&
        !savedSessionVerificationPending &&
        !_isExpiringSession &&
        !browserSignInBusy &&
        !_account.writing &&
        _mayVerifySavedSession;
    if (!mayTake()) return;
    final epoch = _sessionEpoch;
    final token = await _store.token();
    if (token == null || epoch != _sessionEpoch || !mayTake()) return;
    _sessionValidationPending = true;
    await _recoverSavedSession(allowAutoConnect: false);
  }

  Future<String?> _readSavedSessionToken() async {
    final clock = Stopwatch()..start();
    _traceControllerPhase('storage', 'saved_session_storage', 'begin');
    final epoch = _sessionEpoch;
    try {
      final token = await _store.token();
      if (!_isCurrentSessionEpoch(epoch)) return null;
      _sessionStorageUnavailable = false;
      _savedSessionVerificationErrorMessage = null;
      _traceControllerPhase(
        'storage',
        'saved_session_storage',
        'completed',
        code: token == null ? 'absent' : 'present',
        durationMs: clock.elapsedMilliseconds,
      );
      return token;
    } catch (error) {
      if (_isCurrentSessionEpoch(epoch)) {
        // A failed protected-store read cannot establish that no account was
        // saved. Keep the value on disk and offer passive verification only.
        _sessionStorageUnavailable = true;
        _sessionValidationPending = true;
        _sessionStorageFailureCode = error is PlatformException
            ? error.code
            : null;
        // On Linux the store answers through fuzevpnd, whose refusal is an
        // authorization to obtain, not an unreadable session.
        _savedSessionVerificationErrorMessage =
            (error is PlatformException
                ? AppController._linuxServiceMessage(error.code)
                : null) ??
            'Votre session enregistrée ne peut pas être lue. Réessayez la vérification.';
        _traceSavedSessionVerification(
          'saved_session_storage_unavailable',
          error: error,
          stage: 'saved_session_storage',
          durationMs: clock.elapsedMilliseconds,
        );
      }
      return null;
    }
  }

  void _traceSavedSessionVerification(
    String event, {
    String? code,
    Object? error,
    String stage = 'session_validation',
    int? durationMs,
  }) {
    if (error != null) {
      _traceControllerFailure(
        'account',
        stage,
        error,
        event: event,
        durationMs: durationMs,
      );
      return;
    }
    _traceControllerPhase(
      'account',
      stage,
      event,
      code: code,
      durationMs: durationMs,
    );
  }

  void _cancelSavedSessionVerificationRetry() {
    _savedSessionVerificationTimer?.cancel();
    _savedSessionVerificationTimer = null;
    _savedSessionVerificationRetries = 0;
  }

  void _scheduleSavedSessionVerificationRetry() {
    final delays = _launchWaits
        ? AppController._serviceStartupVerificationDelays
        : AppController._savedSessionVerificationDelays;
    if (_disposed ||
        _isSigningOut ||
        !isInitialized ||
        (!savedSessionVerificationPending &&
            !(_launchWaits &&
                (!apiReachable || _connectionPreferencesPending))) ||
        _sessionRecoveryInProgress ||
        _runtimeVerificationPending ||
        isConnectionBusy ||
        (requiresExplicitDisconnect &&
            vpnStatus != VpnStatus.connected &&
            !_apiReachableUnderRetainedProtection) ||
        runtimeOwnedByAnotherUser ||
        _savedSessionVerificationTimer != null ||
        _savedSessionVerificationRetries >= delays.length) {
      return;
    }
    final epoch = _sessionEpoch;
    final delay = delays[_savedSessionVerificationRetries++];
    _savedSessionVerificationTimer = Timer(Duration(milliseconds: delay), () {
      _savedSessionVerificationTimer = null;
      if (!_disposed && epoch == _sessionEpoch) {
        _api.invalidateBootstrapCache();
        unawaited(() async {
          if (savedSessionVerificationPending) {
            await _recoverSavedSession(allowAutoConnect: false);
          } else if (_launchWaits && !apiReachable) {
            final saved = await _safe(_store.selectedLocation());
            if (!_disposed && epoch == _sessionEpoch) {
              await refreshLocations(saved);
            }
          }
          if (_disposed || epoch != _sessionEpoch) return;
          await _resumeLaunchRequest();
          _scheduleSavedSessionVerificationRetry();
        }());
      }
    });
  }

  Future<void> _recoverSavedSession({bool allowAutoConnect = true}) async {
    if (!canRetrySavedSessionVerification) return;
    // Under a retained protection the account is only verified: nothing
    // connects or migrates from it.
    final revision = _tunnelRevision;
    bool mayConnect() =>
        allowAutoConnect &&
        !_launchWasStopped &&
        revision == _tunnelRevision &&
        !(requiresExplicitDisconnect && vpnStatus != VpnStatus.connected);
    final clock = Stopwatch()..start();
    _traceControllerPhase('account', 'saved_session_recovery', 'begin');
    final epoch = _sessionEpoch;
    _sessionRecoveryInProgress = true;
    _notifyIfActive();
    try {
      final token = await _readSavedSessionToken();
      if (!_isCurrentSessionEpoch(epoch)) return;
      if (_sessionStorageUnavailable) return;
      if (token == null) {
        _sessionValidationPending = false;
        _cancelSavedSessionVerificationRetry();
        return;
      }
      await _loadProfile(token);
      final userId = profile?.userId;
      bool current() => _isCurrentSession(epoch, userId);
      if (userId == null || !current() || savedSessionVerificationPending) {
        return;
      }
      final savedLocation = await _safe(_store.selectedLocation());
      if (!current()) return;
      await refreshLocations(savedLocation);
      if (!current()) return;
      await refreshDevices();
      if (!current()) return;
      if (mayConnect()) await _resumeStoredLocationMigration();
      if (!PlatformFeatures.isLinux && current() && mayConnect()) {
        await _connectOnLaunch();
      }
    } catch (error) {
      _traceControllerFailure(
        'account',
        'saved_session_recovery',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      rethrow;
    } finally {
      _sessionRecoveryInProgress = false;
      _scheduleSavedSessionVerificationRetry();
      unawaited(_serveLaunchRequest());
      _traceControllerPhase(
        'account',
        'saved_session_recovery',
        'finished',
        code: savedSessionVerificationPending
            ? 'verification_pending'
            : 'settled',
        durationMs: clock.elapsedMilliseconds,
      );
      _notifyIfActive();
    }
  }
}
