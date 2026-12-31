import 'package:yaml/yaml.dart';

/// Returns whether [text] looks like a Clash or Clash.Meta YAML configuration.
///
/// Requires a top-level `proxies:` key. JSON objects and bare YAML lists are
/// excluded.
bool looksLikeClashYaml(String text) {
  return !text.startsWith('{') &&
      RegExp(r'^proxies\s*:', multiLine: true).hasMatch(text);
}

/// Converts Clash and Clash.Meta proxies into flat libXray outbound maps.
///
/// Supports Shadowsocks without plugins, VMess, VLESS, Trojan, Hysteria 2,
/// and SOCKS5. Transport and security options are mapped to Xray's
/// `streamSettings` where applicable.
///
/// Skips TUIC, Hysteria v1, AnyTLS, SSR, WireGuard, HTTP proxies, DIRECT,
/// REJECT, unknown types, unsupported transports, and malformed entries.
///
/// Returns an empty list for invalid YAML or an unsupported root structure.
/// A malformed proxy does not prevent conversion of the remaining proxies.
List<Map<String, dynamic>> parseClashYaml(String text) {
  final outbounds = <Map<String, dynamic>>[];

  try {
    final root = loadYaml(text);
    if (root is! Map) return outbounds;

    final proxies = root['proxies'];
    if (proxies is! List) return outbounds;

    for (final proxy in proxies) {
      try {
        if (proxy is! Map) continue;

        final outbound = _convertProxy(_asMap(proxy));
        if (outbound != null) {
          outbounds.add(outbound);
        }
      } catch (_) {
        // Ignore malformed entries and continue with the remaining proxies.
      }
    }
  } catch (_) {
    // Preserve any successfully converted entries.
  }

  return outbounds;
}

/// Converts a single Clash proxy into a flat Xray outbound.
Map<String, dynamic>? _convertProxy(Map<String, dynamic> proxy) {
  final type = _text(proxy['type']).toLowerCase();
  final server = _text(proxy['server']);
  final port = _parsePort(proxy['port']);

  if (type.isEmpty || server.isEmpty || port == null) return null;

  final name = _text(proxy['name']);
  final settings = <String, dynamic>{
    'address': server,
    'port': port,
  };

  String protocol;
  Map<String, dynamic>? streamSettings;

  switch (type) {
    case 'ss':
      // Xray does not support Clash Shadowsocks plugins.
      if (_text(proxy['plugin']).isNotEmpty) return null;

      final cipher = _text(proxy['cipher']);
      final password = _string(proxy['password']);
      if (cipher.isEmpty || password.isEmpty) return null;

      protocol = 'shadowsocks';
      settings['method'] = cipher;
      settings['password'] = password;

    case 'vmess':
      final uuid = _text(proxy['uuid']);
      if (uuid.isEmpty) return null;

      final cipher = _text(proxy['cipher']).toLowerCase();
      const supportedCiphers = {
        'auto',
        'none',
        'aes-128-gcm',
        'chacha20-poly1305',
      };

      protocol = 'vmess';
      settings['id'] = uuid;
      settings['security'] =
          supportedCiphers.contains(cipher) ? cipher : 'auto';

      streamSettings = _buildStreamSettings(proxy, type, server);
      if (streamSettings == null) return null;

    case 'vless':
      final uuid = _text(proxy['uuid']);
      if (uuid.isEmpty) return null;

      final flow = _text(proxy['flow']);

      protocol = 'vless';
      settings['id'] = uuid;
      settings['encryption'] = 'none';
      if (flow.isNotEmpty) settings['flow'] = flow;

      streamSettings = _buildStreamSettings(proxy, type, server);
      if (streamSettings == null) return null;

    case 'trojan':
      final password = _string(proxy['password']);
      if (password.isEmpty) return null;

      protocol = 'trojan';
      settings['password'] = password;

      streamSettings = _buildStreamSettings(proxy, type, server);
      if (streamSettings == null) return null;

    case 'hysteria2':
    case 'hy2':
      final password = _string(proxy['password']);
      if (password.isEmpty) return null;

      protocol = 'hysteria';
      settings['version'] = 2;
      streamSettings = _buildHysteria2StreamSettings(
        proxy,
        server,
        password,
      );

    case 'socks5':
      protocol = 'socks';

      final username = _string(proxy['username']);
      final password = _string(proxy['password']);

      if (username.isNotEmpty) settings['user'] = username;
      if (password.isNotEmpty) settings['pass'] = password;

    default:
      return null;
  }

  return <String, dynamic>{
    'tag': name.isNotEmpty ? name : type,
    'protocol': protocol,
    'settings': settings,
    if (streamSettings != null) 'streamSettings': streamSettings,
  };
}

/// Maps Clash VMess, VLESS, and Trojan transports and security options.
///
/// Returns null for unsupported networks or incomplete REALITY settings.
Map<String, dynamic>? _buildStreamSettings(
  Map<String, dynamic> proxy,
  String type,
  String server,
) {
  final rawNetwork = _text(proxy['network']).toLowerCase();
  final network = switch (rawNetwork) {
    '' || 'tcp' => 'tcp',
    'ws' => 'websocket',
    'grpc' => 'grpc',
    'h2' || 'http' || 'xhttp' => 'xhttp',
    'httpupgrade' => 'httpupgrade',
    _ => null,
  };

  if (network == null) return null;

  final wsOpts = _asMap(proxy['ws-opts']);
  final wsHeaders = _asMap(wsOpts['headers']);
  final wsHost = _headerValue(wsHeaders, 'host');

  final explicitServerName = _firstNonEmpty([
    proxy['servername'],
    proxy['sni'],
  ]);

  final serverName = _firstNonEmpty([
    explicitServerName,
    wsHost,
    server,
  ]);

  final fingerprint = _text(proxy['client-fingerprint']);
  final tls = _asBool(proxy['tls'], fallback: type == 'trojan');
  final reality = _asMap(proxy['reality-opts']);
  final useReality = type == 'vless' && reality.isNotEmpty;

  final stream = <String, dynamic>{
    'network': network,
    'security': useReality ? 'reality' : (tls ? 'tls' : 'none'),
  };

  if (useReality) {
    final publicKey = _text(reality['public-key']);
    if (publicKey.isEmpty) return null;

    stream['realitySettings'] = <String, dynamic>{
      'serverName': serverName,
      'publicKey': publicKey,
      'shortId': _text(reality['short-id']),
      if (fingerprint.isNotEmpty) 'fingerprint': fingerprint,
    };
  } else if (tls) {
    final alpn = _parseAlpn(proxy['alpn']);

    stream['tlsSettings'] = <String, dynamic>{
      'serverName': serverName,
      if (alpn.isNotEmpty) 'alpn': alpn,
      if (fingerprint.isNotEmpty) 'fingerprint': fingerprint,
      if (_asBool(proxy['skip-cert-verify'])) 'allowInsecure': true,
    };
  }

  switch (network) {
    case 'websocket':
      stream['wsSettings'] = _buildWebSocketSettings(
        wsOpts,
        wsHeaders,
        wsHost,
      );

    case 'grpc':
      final opts = _asMap(proxy['grpc-opts']);

      stream['grpcSettings'] = <String, dynamic>{
        'serviceName': _text(opts['grpc-service-name']),
        if (explicitServerName.isNotEmpty) 'authority': explicitServerName,
      };

    case 'xhttp':
      stream['xhttpSettings'] = _buildXhttpSettings(proxy);

    case 'httpupgrade':
      final opts = _asMap(proxy['httpupgrade-opts']);
      final headers = _asMap(opts['headers']);
      final host = _firstNonEmpty([
        opts['host'],
        _headerValue(headers, 'host'),
      ]);

      stream['httpupgradeSettings'] = <String, dynamic>{
        'path': _firstNonEmpty([opts['path'], '/']),
        if (host.isNotEmpty) 'host': host,
      };

    case 'tcp':
      if (proxy['http-opts'] is Map) {
        stream['tcpSettings'] = _buildTcpHttpSettings(
          _asMap(proxy['http-opts']),
        );
      }
  }

  return stream;
}

/// Moves the case-insensitive WebSocket Host header into Xray's `host`
/// field and preserves all other scalar headers as strings.
Map<String, dynamic> _buildWebSocketSettings(
  Map<String, dynamic> opts,
  Map<String,
 dynamic> headers,
  String host,
) {
  final remainingHeaders = <String, String>{
    for (final entry in headers.entries)
      if (entry.key.toLowerCase() != 'host' &&
          entry.value != null &&
          entry.value is! Map &&
          entry.value is! List)
        entry.key: _string(entry.value),
  };

  return <String, dynamic>{
    'path': _firstNonEmpty([opts['path'], '/']),
    if (host.isNotEmpty) 'host': host,
    if (remainingHeaders.isNotEmpty) 'headers': remainingHeaders,
  };
}

Map<String, dynamic> _buildXhttpSettings(Map<String, dynamic> proxy) {
  final xhttpOpts = _asMap(proxy['xhttp-opts']);
  final h2Opts = _asMap(proxy['h2-opts']);
  final h2Host = h2Opts['host'];

  final host = _firstNonEmpty([
    xhttpOpts['host'],
    if (h2Host is List)
      if (h2Host.isNotEmpty) h2Host.first
    else
      h2Host,
  ]);
  final mode = _text(xhttpOpts['mode']);

  return <String, dynamic>{
    'path': _firstNonEmpty([
      xhttpOpts['path'],
      h2Opts['path'],
      '/',
    ]),
    if (host.isNotEmpty) 'host': host,
    if (mode.isNotEmpty) 'mode': mode,
  };
}

Map<String, dynamic> _buildTcpHttpSettings(Map<String, dynamic> opts) {
  final rawPath = opts['path'];
  final path = _firstNonEmpty([
    rawPath is List ? (rawPath.isEmpty ? null : rawPath.first) : rawPath,
    '/',
  ]);

  final headers = _asMap(opts['headers']);
  final rawHost = headers['Host'];
  final hosts = (rawHost is List ? rawHost : [rawHost])
      .map(_text)
      .where((host) => host.isNotEmpty)
      .toList();

  return <String, dynamic>{
    'header': <String, dynamic>{
      'type': 'http',
      'request': <String, dynamic>{
        'path': <String>[path],
        if (hosts.isNotEmpty)
          'headers': <String, dynamic>{
            'Host': hosts,
          },
      },
    },
  };
}

Map<String, dynamic> _buildHysteria2StreamSettings(
  Map<String, dynamic> proxy,
  String server,
  String password,
) {
  final alpn = _parseAlpn(proxy['alpn']);
  final obfs = _text(proxy['obfs']);
  final obfsPassword = _string(proxy['obfs-password']);

  return <String, dynamic>{
    'network': 'hysteria',
    'security': 'tls',
    'tlsSettings': <String, dynamic>{
      'serverName': _firstNonEmpty([proxy['sni'], server]),
      'alpn': alpn.isNotEmpty ? alpn : <String>['h3'],
      if (_asBool(proxy['skip-cert-verify'])) 'allowInsecure': true,
    },
    'hysteriaSettings': <String, dynamic>{
      'version': 2,
      'auth': password,
    },
    if (obfs == 'salamander' && obfsPassword.isNotEmpty)
      'finalmask': <String, dynamic>{
        'udp': <Map<String, dynamic>>[
          <String, dynamic>{
            'type': 'salamander',
            'settings': <String, dynamic>{
              'password': obfsPassword,
            },
          },
        ],
      },
  };
}

Map<String, dynamic> _asMap(Object? v) {
  if (v is! Map) return <String, dynamic>{};

  return <String, dynamic>{
    for (final entry in v.entries) entry.key.toString(): entry.value,
  };
}

String _text(Object? v) => v?.toString().trim() ?? '';

String _string(Object? v) => v?.toString() ?? '';

String _firstNonEmpty(List<Object?> values) {
  for (final value in values) {
    final text = _text(value);
    if (text.isNotEmpty) return text;
  }

  return '';
}

String _headerValue(Map headers, String name) {
  final lowerName = name.toLowerCase();

  for (final entry in headers.entries) {
    if (entry.key.toString().toLowerCase() == lowerName) {
      return _text(entry.value);
    }
  }

  return '';
}

int? _parsePort(Object? v) {
  final port = switch (v) {
    int value => value,
    String value => int.tryParse(value.trim(), radix: 10),
    _ => null,
  };

  if (port == null || port < 1 || port > 65535) return null;

  return port;
}

bool _asBool(Object? v, {bool fallback = false}) {
  if (v is bool) return v;

  if (v is String) {
    final value = v.trim().toLowerCase();
    if (value == 'true' || value == '1') return true;
  }

  return fallback;
}

List<String> _parseAlpn(Object? v) {
  if (v is List) {
    return v.map(_text).where((value) => value.isNotEmpty).toList();
  }

  if (v is String) {
    return v.split(',').map(_text).where((value) => value.isNotEmpty).toList();
  }

  return <String>[];
}
