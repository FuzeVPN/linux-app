// SPDX-License-Identifier: MPL-2.0
// Synthetic launches only: no program is started and no page is opened.
import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_linux/core/external_browser.dart';

class _Process implements Process {
  _Process(this.exitCode);

  @override
  final Future<int> exitCode;

  @override
  int get pid => 4242;

  @override
  bool kill([ProcessSignal signal = ProcessSignal.sigterm]) => false;

  @override
  IOSink get stdin => throw UnimplementedError();

  @override
  Stream<List<int>> get stdout => const Stream.empty();

  @override
  Stream<List<int>> get stderr => const Stream.empty();
}

class _Launches {
  final starts = <(String, List<String>, ProcessStartMode)>[];
  final fallbacks = <Uri>[];
  bool fallbackResult = true;

  ExternalBrowser browser({
    required bool linux,
    FutureOr<Process> Function()? process,
    Duration settle = const Duration(seconds: 3),
  }) => ExternalBrowser(
    linux: linux,
    settle: settle,
    start: (executable, arguments, {mode = ProcessStartMode.normal}) async {
      starts.add((executable, arguments, mode));
      return process == null ? _Process(Future.value(0)) : await process();
    },
    fallback: (url) async {
      fallbacks.add(url);
      return fallbackResult;
    },
  );
}

void main() {
  final url = Uri.parse('https://app.fuzevpn.example/desktop/connect?state=x');

  test('Linux starts the browser in a systemd scope of its own', () async {
    final launches = _Launches();
    expect(await launches.browser(linux: true).open(url), isTrue);
    expect(launches.starts, hasLength(1));
    final (executable, arguments, mode) = launches.starts.single;
    expect(executable, 'systemd-run');
    expect(arguments, [
      '--user',
      '--scope',
      '--quiet',
      '--collect',
      '--description=Web browser opened by FuzeVPN',
      '--',
      'xdg-open',
      url.toString(),
    ]);
    // No pipe that a browser still running could write to after the
    // interface quits.
    expect(mode, ProcessStartMode.inheritStdio);
    expect(launches.fallbacks, isEmpty);
  });

  test('without systemd-run, the launcher of the toolkit is used', () async {
    final launches = _Launches();
    final browser = launches.browser(
      linux: true,
      process: () => throw const ProcessException('systemd-run', []),
    );
    expect(await browser.open(url), isTrue);
    expect(launches.fallbacks, [url]);
    launches.fallbackResult = false;
    expect(await browser.open(url), isFalse);
  });

  test('a failed scope or xdg-open falls back to the toolkit', () async {
    final launches = _Launches();
    final browser = launches.browser(
      linux: true,
      process: () => _Process(Future.value(1)),
    );
    expect(await browser.open(url), isTrue);
    expect(launches.starts, hasLength(1));
    expect(launches.fallbacks, [url]);
  });

  test('xdg-open still running after the delay counts as opened', () async {
    // Without a known desktop, xdg-open runs the browser itself until it
    // ends: the page is open, and nothing else may be started.
    final launches = _Launches();
    final running = Completer<int>();
    final browser = launches.browser(
      linux: true,
      process: () => _Process(running.future),
      settle: const Duration(milliseconds: 10),
    );
    expect(await browser.open(url), isTrue);
    expect(launches.fallbacks, isEmpty);
    running.complete(0);
  });

  test('Windows keeps the launcher of the toolkit', () async {
    final launches = _Launches();
    expect(await launches.browser(linux: false).open(url), isTrue);
    expect(launches.starts, isEmpty);
    expect(launches.fallbacks, [url]);
  });

  test('tests never start a program of the host', () async {
    // test/flutter_test_config.dart sets debugToolkitOnly.
    expect(ExternalBrowser.debugToolkitOnly, isTrue);
    final fallbacks = <Uri>[];
    final browser = ExternalBrowser(
      linux: true,
      fallback: (url) async {
        fallbacks.add(url);
        return true;
      },
    );
    expect(await browser.open(url), isTrue);
    expect(fallbacks, [url]);
  });
}
