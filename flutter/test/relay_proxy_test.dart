import 'package:flutter_hbb/utils/relay_proxy.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('parseRelayProxyUrl', () {
    test('treats empty or whitespace as disabled', () {
      expect(parseRelayProxyUrl('').config, isNull);
      expect(parseRelayProxyUrl('').errorKey, isNull);
      expect(parseRelayProxyUrl('   ').config, isNull);
      expect(isRelayProxyConfigured(''), isFalse);
    });

    test('parses supported schemes and schemeless host:port', () {
      final socks = parseRelayProxyUrl('socks5://127.0.0.1:7890');
      expect(socks.errorKey, isNull);
      expect(socks.config?.server, 'socks5://127.0.0.1:7890');
      expect(isRelayProxyConfigured('socks5://127.0.0.1:7890'), isTrue);

      final http = parseRelayProxyUrl('http://proxy.example.com:8080');
      expect(http.errorKey, isNull);
      expect(http.config?.server, 'http://proxy.example.com:8080');

      final https = parseRelayProxyUrl('https://proxy.example.com');
      expect(https.errorKey, isNull);
      expect(https.config?.server, 'https://proxy.example.com');

      final schemeless = parseRelayProxyUrl('127.0.0.1:7890');
      expect(schemeless.errorKey, isNull);
      expect(schemeless.config?.server, 'socks5://127.0.0.1:7890');

      final ipv6 = parseRelayProxyUrl('socks5://[::1]:7890');
      expect(ipv6.errorKey, isNull);
      expect(ipv6.config?.server, 'socks5://[::1]:7890');
    });

    test('decodes percent-encoded credentials', () {
      final parsed =
          parseRelayProxyUrl('socks5://user%40corp:p%3Aa%2Fs%25s@127.0.0.1:7890');
      expect(parsed.errorKey, isNull);
      expect(parsed.config?.server, 'socks5://127.0.0.1:7890');
      expect(parsed.config?.username, 'user@corp');
      expect(parsed.config?.password, 'p:a/s%s');
    });

    test('rejects invalid URLs and unsupported schemes', () {
      expect(
        parseRelayProxyUrl('ftp://127.0.0.1:21').errorKey,
        'Unsupported relay proxy scheme',
      );
      expect(
        parseRelayProxyUrl('socks5://').errorKey,
        'Invalid relay proxy URL',
      );
      expect(
        parseRelayProxyUrl('socks5://127.0.0.1:99999').errorKey,
        'Invalid relay proxy URL',
      );
      expect(isRelayProxyConfigured('ftp://127.0.0.1:21'), isFalse);
    });
  });

  group('buildRelayProxyOption', () {
    test('clears option when server is empty', () {
      final res = buildRelayProxyOption(
        server: '   ',
        username: 'user',
        password: 'secret',
      );
      expect(res.errorKey, isNull);
      expect(res.value, '');
    });

    test('builds URL with percent-encoded credentials and round-trips', () {
      final res = buildRelayProxyOption(
        server: '127.0.0.1:7890',
        username: 'user@corp',
        password: 'p:a/s%s',
      );
      expect(res.errorKey, isNull);
      expect(res.value, 'socks5://user%40corp:p%3Aa%2Fs%25s@127.0.0.1:7890');

      final parsed = parseRelayProxyUrl(res.value!);
      expect(parsed.config?.server, 'socks5://127.0.0.1:7890');
      expect(parsed.config?.username, 'user@corp');
      expect(parsed.config?.password, 'p:a/s%s');
    });

    test('preserves credentials pasted directly into server field', () {
      final res = buildRelayProxyOption(
        server: 'http://alice:secret@proxy.local:8080',
        username: '',
        password: '',
      );
      expect(res.errorKey, isNull);
      expect(res.value, 'http://alice:secret@proxy.local:8080');
    });
  });
}
