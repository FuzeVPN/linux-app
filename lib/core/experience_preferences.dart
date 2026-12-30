// SPDX-License-Identifier: MPL-2.0
import 'secure_store.dart';

/// User choices are committed in submission order. A connection waits for
/// those writes, whereas a best-effort update to the history runs separately.
class ExperiencePreferences {
  ExperiencePreferences({
    required this._store,
    required this._load,
    required this._isDisposed,
    required this._onChanged,
  });

  final SecureStore _store;
  final Future<List<String>?> Function(
    Future<List<String>> action, {
    required String stage,
    void Function()? onFailure,
  })
  _load;
  final bool Function() _isDisposed;
  final void Function() _onChanged;

  Set<String> favorites = {};
  List<String> recent = [];
  bool _favoritesReadPending = false;
  bool _recentReadPending = false;
  bool get readsPending => _favoritesReadPending || _recentReadPending;
  bool get recentReadPending => _recentReadPending;

  Future<void> _writes = Future.value();
  Future<void> _recentLocationsQueue = Future.value();
  int _pendingWrites = 0;
  String? _writeError;
  Future<void> get writes => _writes;
  int get pendingWrites => _pendingWrites;
  String? get writeError => _writeError;

  Future<void> loadLocations() async {
    final (savedFavorites, savedRecent) = await (
      _load(
        _store.favoriteLocationIds(),
        stage: 'preferences_favorites',
        onFailure: () => _favoritesReadPending = true,
      ),
      _load(
        _store.recentLocationIds(),
        stage: 'preferences_recent_locations',
        onFailure: () => _recentReadPending = true,
      ),
    ).wait;
    if (_isDisposed()) return;
    favorites = {...?savedFavorites};
    recent = [...?savedRecent];
  }

  Future<void> retryLocations() async {
    if (_favoritesReadPending) {
      final saved = await _load(
        _store.favoriteLocationIds(),
        stage: 'preferences_favorites',
      );
      if (_isDisposed()) return;
      // A favorite changed meanwhile was already merged with the record.
      if (saved != null && _favoritesReadPending) {
        _favoritesReadPending = false;
        favorites = {...saved};
      }
    }
    if (_recentReadPending) await _saveRecentLocations(write: false);
  }

  /// History is also the fallback destination when no server was selected.
  /// A more recent connection or a superseding selection wins over this read.
  Future<void> retryRecentForSelection(bool Function() stillCurrent) async {
    final saved = await _load(
      _store.recentLocationIds(),
      stage: 'preferences_recent_locations',
    );
    if (_isDisposed() ||
        !stillCurrent() ||
        !_recentReadPending ||
        saved == null) {
      return;
    }
    _recentReadPending = false;
    recent = recent.isEmpty ? saved : _mergeRecentLocations(recent, saved);
  }

  /// [commit] publishes only a successful write. The returned status belongs
  /// to this request even if another preference subsequently clears the error.
  Future<bool> persist(
    Future<void> Function() write,
    void Function() commit,
    String failureMessage,
  ) async {
    _pendingWrites++;
    var saved = false;
    final operation = _writes.then((_) async {
      try {
        await write();
        if (_isDisposed()) return;
        commit();
        _writeError = null;
        saved = true;
      } catch (_) {
        if (_isDisposed()) return;
        _writeError = failureMessage;
      }
      _onChanged();
    });
    // A listener can submit another change synchronously. It must see this
    // operation in the queue before it observes the pending write.
    _writes = operation;
    try {
      if (!_isDisposed()) _onChanged();
      await operation;
      return saved;
    } finally {
      _pendingWrites--;
      if (!_isDisposed()) _onChanged();
    }
  }

  Future<bool> toggleFavorite(String id) {
    late final Set<String> next;
    return persist(
      () async {
        // Compute inside the queue, from the last successful commit.
        next = _favoritesReadPending
            ? {...await _store.favoriteLocationIds()}
            : {...favorites};
        if (!next.add(id)) next.remove(id);
        await _store.saveFavoriteLocationIds(next);
      },
      () {
        _favoritesReadPending = false;
        favorites = next;
      },
      'Ce favori n’a pas pu être enregistré sur cet ordinateur.',
    );
  }

  Future<void> recordRecent(String id) {
    recent = _mergeRecentLocations([id], recent);
    return _saveRecentLocations();
  }

  static List<String> _mergeRecentLocations(
    List<String> latest,
    List<String> older,
  ) => {...latest, ...older}.take(5).toList(growable: false);

  /// Never replace an unreadable history. Merge new destinations first
  /// once the store answers, including connections made during the read.
  Future<void> _saveRecentLocations({bool write = true}) =>
      _recentLocationsQueue = _recentLocationsQueue.then((_) async {
        if (_isDisposed()) return;
        try {
          if (_recentReadPending) {
            final saved = await _store.recentLocationIds();
            if (_isDisposed()) return;
            _recentReadPending = false;
            recent = _mergeRecentLocations(recent, saved);
            _onChanged();
          }
          if (write) await _store.saveRecentLocationIds(recent);
        } catch (_) {
          // A history write failure does not invalidate a VPN connection.
        }
      });
}
