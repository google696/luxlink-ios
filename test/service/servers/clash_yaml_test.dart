import 'package:flutter_test/flutter_test.dart';
import 'package:onexray/service/servers/clash_yaml.dart';

const _yaml = '''
mixed-port: 7890
proxies:
  - name: SS节点
    type: ss
    server: ss.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw1
  - name: VMess WS
    type: vmess
    server: vm.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    alterId: 0
    cipher: auto
    network: ws
    tls: true
    servername: cdn.example.com
    ws-opts:
      path: /ws-path
      headers:
        Host: cdn.example.com
  - name: VLESS Reality
    type: vless
    server: vl.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    flow: xtls-rprx-vision
    network: tcp
    tls: true
    servername: www.microsoft.com
    client-fingerprint: chrome
    reality-opts:
      public-key: abcDEF123
      short-id: ab12
  - name: Trojan
    type: trojan
    server: tj.example.com
    port: 443
    password: pw2
    sni: tj.example.com
    skip-cert-verify: true
  - name: Hy2
    type: hysteria2
    server: hy.example.com
    port: 443
    password: pw3
    sni: hy.example.com
    obfs: salamander
    obfs-password: obfspw
  - name: TUIC skip
    type: tuic
    server: tu.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    password: pw4
  - name: SS plugin skip
    type: ss
    server: sp.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw5
    plugin: obfs
proxy-groups:
  - name: PROXY
    type: select
    proxies: [SS节点]
rules:
  - MATCH,PROXY
''';

void main() {
  test('detects Clash YAML', () {
    expect(looksLikeClashYaml(_yaml), isTrue);
    expect(looksLikeClashYaml('vmess://abc'), isFalse);
    expect(looksLikeClashYaml('{"proxies": []}'), isFalse);
  });

  test('converts supported proxies and skips unsupported ones', () {
    final outbounds = parseClashYaml(_yaml);
    expect(outbounds.map((o) => o['tag']), [
      'SS节点',
      'VMess WS',
      'VLESS Reality',
      'Trojan',
      'Hy2',
    ]);

    final ss = outbounds[0];
    expect(ss['protocol'], 'shadowsocks');
    expect(ss['settings']['method'], 'aes-256-gcm');

    final vmess = outbounds[1];
    expect(vmess['protocol'], 'vmess');
    expect(vmess['streamSettings']['network'], 'websocket');
    expect(vmess['streamSettings']['security'], 'tls');
    expect(vmess['streamSettings']['wsSettings']['path'], '/ws-path');
    expect(vmess['streamSettings']['wsSettings']['host'], 'cdn.example.com');
    expect(
      vmess['streamSettings']['tlsSettings']['serverName'],
      'cdn.example.com',
    );

    final vless = outbounds[2];
    expect(vless['settings']['flow'], 'xtls-rprx-vision');
    expect(vless['streamSettings']['security'], 'reality');
    expect(vless['streamSettings']['realitySettings']['publicKey'], 'abcDEF123');

    final trojan = outbounds[3];
    expect(trojan['streamSettings']['security'], 'tls');
    expect(trojan['streamSettings']['tlsSettings']['allowInsecure'], isTrue);

    final hy2 = outbounds[4];
    expect(hy2['protocol'], 'hysteria');
    expect(hy2['streamSettings']['hysteriaSettings']['auth'], 'pw3');
    expect(
      hy2['streamSettings']['finalmask']['udp'][0]['settings']['password'],
      'obfspw',
    );
  });

  test('invalid input returns empty list', () {
    expect(parseClashYaml('not yaml: ['), isEmpty);
    expect(parseClashYaml('proxies: []'), isEmpty);
    expect(parseClashYaml(''), isEmpty);
  });
}
