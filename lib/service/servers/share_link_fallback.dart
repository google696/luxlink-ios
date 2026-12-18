import 'dart:convert';

/// Fallback parser for share-link formats libXray rejects.
///
/// libXray's convertShareLinksToXrayJson only accepts VMessAEAD URL links,
/// VLESS, SS, SOCKS and Trojan. The classic `vmess://base64(JSON)` link and
/// `hysteria2://` / `hy2://` links — both common in subscriptions — fail
/// there, so they are converted to flat Xray outbounds here instead.
class LegacyShareLinkResult {
  final List<Map<String, dynamic>> outbounds;
  final String remainingText;
  const LegacyShareLinkResult(this.outbounds, this.remainingText);
}

LegacyShareLinkResult parseLegacyShareLinks(String text) {
  final lines = _expandBase64Blob(text);
  final outbounds = <Map<String, dynamic>>[];
  final remaining = <String>[];
  for (final line in lines) {
    final trimmed = line.trim();
    if (trimmed.isEmpty) continue;
    final outbound = _parseLine(trimmed);
    if (outbound != null) {
      outbounds.add(outbound);
    } else {
      remaining.add(trimmed);
    }
  }
  return LegacyShareLinkResult(outbounds, remaining.join('\n'));
}

/// A whole subscription body is often one base64 blob of share links.
List<String> _expandBase64Blob(String text) {
  final trimmed = text.trim();
  if (trimmed.contains('://')) return text.split('\n');
  final decoded = _tryBase64Decode(trimmed.replaceAll(RegExp(r'\s+'), ''));
  if (decoded == null) return text.split('\n');
  if (decoded.contains('://')) return decoded.split('\n');
  // Single bare payload (e.g. vmess JSON), possibly wrapped across lines.
  if (decoded.trimLeft().startsWith('{')) {
    return [trimmed.replaceAll(RegExp(r'\s+'), '')];
  }
  return text.split('\n');
}

String? _tryBase64Decode(String value) {
  var normalized = value
      .replaceAll(RegExp(r'\s+'), '')
      .replaceAll('-', '+')
      .replaceAll('_', '/');
  final remainder = normalized.length % 4;
  if (remainder != 0) normalized += '=' * (4 - remainder);
  try {
    return utf8.decode(base64Decode(normalized));
  } catch (_) {
    return null;
  }
}

Map<String, dynamic>? _parseLine(String line) {
  final lower = line.toLowerCase();
  if (lower.startsWith('vmess://')) return _parseVmess(line.substring(8));
  if (lower.startsWith('hysteria2://') || lower.startsWith('hy2://')) {
    return _parseHysteria2(line);
  }
  // Bare base64 payload without the vmess:// prefix.
  if (!line.contains('://') && !line.contains(' ')) {
    return _parseVmess(line);
  }
  return null;
}

Map<String, dynamic>? _parseVmess(String body) {
  // VMessAEAD URL form (vmess://uuid@host:port?...) is handled by libXray.
  if (body.contains('@')) return null;
  final decoded = _tryBase64Decode(body.split('#').first.trim());
  if (decoded == null) return null;
  final Object? json;
  try {
    json = jsonDecode(decoded);
  } catch (_) {
    return null;
  }
  if (json is! Map<String, dynamic>) return null;
  final map = json;
  String str(String key) => map[key]?.toString().trim() ?? '';
  final address = str('add');
  final id = str('id');
  final port = int.tryParse(str('port'));
  if (address.isEmpty || id.isEmpty || port == null) return null;

  final network = switch (str('net').toLowerCase()) {
    'ws' => 'websocket',
    'h2' || 'http' => 'xhttp',
    'grpc' => 'grpc',
    'httpupgrade' => 'httpupgrade',
    'xhttp' => 'xhttp',
    _ => 'tcp',
  };
  final tls = str('tls').toLowerCase() == 'tls';
  final host = str('host');
  final path = str('path');
  final stream = <String, dynamic>{
    'network': network,
    'security': tls ? 'tls' : 'none',
    if (tls)
      'tlsSettings': {
        'serverName': str('sni').isNotEmpty ? str('sni') : host,
        if (str('alpn').isNotEmpty) 'alpn': str('alpn').split(','),
        if (str('fp').isNotEmpty) 'fingerprint': str('fp'),
        if (str('allowInsecure') == '1' ||
            str('allowInsecure') == 'true' ||
            str('insecure') == '1' ||
            str('insecure') == 'true')
          'allowInsecure': true,
      },
    if (network == 'websocket')
      'wsSettings': {
        'path': path.isEmpty ? '/' : path,
        if (host.isNotEmpty) 'host': host,
      },
    if (network == 'grpc')
      'grpcSettings': {
        'serviceName': path,
        if (host.isNotEmpty) 'authority': host,
      },
    if (network == 'httpupgrade')
      'httpupgradeSettings': {
        'path': path.isEmpty ? '/' : path,
        if (host.isNotEmpty) 'host': host,
      },
    if (network == 'xhttp')
      'xhttpSettings': {
        'path': path.isEmpty ? '/' : path,
        if (host.isNotEmpty) 'host': host,
      },
    if (network == 'tcp' && str('type').toLowerCase() == 'http')
      'tcpSettings': {
        'header': {
          'type': 'http',
          'request': {
            'path': [path.isEmpty ? '/' : path],
            if (host.isNotEmpty)
              'headers': {
                'Host': host.split(','),
              },
          },
        },
      },
  };
  final security = str('scy').toLowerCase();
  return {
    'tag': str('ps').isEmpty ? 'VMess' : str('ps'),
    'protocol': 'vmess',
    'settings': {
      'address': address,
      'port': port,
      'id': id,
      'security': security.isEmpty ? 'auto' : security,
    },
    'streamSettings': stream,
  };
}

Map<String, dynamic>? _parseHysteria2(String line) {
  final uri = Uri.tryParse(line);
  if (uri == null || uri.host.isEmpty || uri.userInfo.isEmpty) return null;
  final query = uri.queryParameters;
  final sni = query['sni'] ?? uri.host;
  final insecure = query['insecure'] == '1' || query['insecure'] == 'true';
  final obfs = query['obfs']?.toLowerCase();
  final obfsPassword = query['obfs-password'] ?? '';
  return {
    'tag': uri.fragment.isEmpty
        ? 'Hysteria2'
        : Uri.decodeComponent(uri.fragment),
    'protocol': 'hysteria',
    'settings': {
      'version': 2,
      'address': uri.host,
      'port': uri.hasPort ? uri.port : 443,
    },
    'streamSettings': {
      'network': 'hysteria',
      'security': 'tls',
      'tlsSettings': {
        'serverName': sni,
        'alpn': ['h3'],
        if (insecure) 'allowInsecure': true,
        if ((query['pinSHA256'] ?? '').isNotEmpty)
          'pinnedPeerCertSha256': query['pinSHA256'],
      },
      'hysteriaSettings': {
        'version': 2,
        'auth': Uri.decodeComponent(uri.userInfo),
      },
      if (obfs == 'salamander' && obfsPassword.isNotEmpty)
        'finalmask': {
          'udp': [
            {
              'type': 'salamander',
              'settings': {'password': obfsPassword},
            },
          ],
        },
    },
  };
}
