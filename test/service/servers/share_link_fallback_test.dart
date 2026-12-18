import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:onexray/service/servers/share_link_fallback.dart';

String vmessPayload() => base64Encode(
  utf8.encode(
    jsonEncode({
      'v': '2',
      'ps': 'Fake VMess',
      'add': 'example.com',
      'port': '443',
      'id': '11111111-2222-3333-4444-555555555555',
      'aid': '0',
      'scy': 'auto',
      'net': 'ws',
      'type': 'none',
      'host': 'cdn.example.com',
      'path': '/ws',
      'tls': 'tls',
      'sni': 'example.com',
    }),
  ),
);

void main() {
  test('classic vmess link converts to outbound', () {
    final result = parseLegacyShareLinks('vmess://${vmessPayload()}');
    expect(result.outbounds, hasLength(1));
    final outbound = result.outbounds.single;
    expect(outbound['protocol'], 'vmess');
    expect(outbound['tag'], 'Fake VMess');
    expect((outbound['settings'] as Map)['address'], 'example.com');
    expect(
      (outbound['streamSettings'] as Map)['network'],
      'websocket',
    );
    expect(result.remainingText, isEmpty);
  });

  test('bare base64 vmess payload without prefix converts', () {
    final result = parseLegacyShareLinks(vmessPayload());
    expect(result.outbounds, hasLength(1));
    expect(result.outbounds.single['protocol'], 'vmess');
  });

  test('pretty vmess JSON with CRLF and unknown fields converts', () {
    final payload = base64Encode(
      utf8.encode(
        '{\r\n  "v": "2",\r\n  "ps": "Fake Pretty",\r\n'
        '  "add": "example.com",\r\n  "port": 443,\r\n'
        '  "id": "11111111-2222-3333-4444-555555555555",\r\n'
        '  "aid": "0",\r\n  "scy": "auto",\r\n  "net": "ws",\r\n'
        '  "type": "none",\r\n  "host": "cdn.example.com",\r\n'
        '  "path": "/ws",\r\n  "tls": "tls",\r\n'
        '  "sni": "example.com",\r\n  "alpn": "",\r\n  "fp": "",\r\n'
        '  "insecure": "0",\r\n  "vcn": "",\r\n  "pcs": ""\r\n}',
      ),
    );
    final result = parseLegacyShareLinks('vmess://$payload');
    expect(result.outbounds, hasLength(1));
    final stream = result.outbounds.single['streamSettings'] as Map;
    expect(stream['network'], 'websocket');
    expect(stream['security'], 'tls');
    expect((stream['tlsSettings'] as Map).containsKey('alpn'), isFalse);
  });

  test('hysteria2 link converts to outbound', () {
    final result = parseLegacyShareLinks(
      'hysteria2://fake-password@example.com:8443?sni=example.com'
      '&obfs=salamander&obfs-password=fake-obfs#Fake%20HY2',
    );
    expect(result.outbounds, hasLength(1));
    final outbound = result.outbounds.single;
    expect(outbound['protocol'], 'hysteria');
    expect(outbound['tag'], 'Fake HY2');
    expect((outbound['settings'] as Map)['port'], 8443);
  });

  test('base64 subscription blob expands and keeps other links', () {
    final blob = base64Encode(
      utf8.encode(
        'vmess://${vmessPayload()}\n'
        'vless://11111111-2222-3333-4444-555555555555@example.com:443'
        '?encryption=none#Fake',
      ),
    );
    final result = parseLegacyShareLinks(blob);
    expect(result.outbounds, hasLength(1));
    expect(result.remainingText, startsWith('vless://'));
  });

  test('unsupported text stays in remaining', () {
    final result = parseLegacyShareLinks('not a link');
    expect(result.outbounds, isEmpty);
    expect(result.remainingText, 'not a link');
  });
}
