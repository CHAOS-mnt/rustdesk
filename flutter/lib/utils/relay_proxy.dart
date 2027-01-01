class RelayProxyConfig {
  final String scheme;
  final String host;
  final int? port;
  final String username;
  final String password;

  const RelayProxyConfig({
    required this.scheme,
    required this.host,
    this.port,
    this.username = '',
    this.password = '',
  });

  String get server {
    final formattedHost = host.contains(':') ? '[$host]' : host;
    final portSuffix = port != null ? ':$port' : '';
    return '$scheme://$formattedHost$portSuffix';
  }
}

class RelayProxyParseResult {
  final RelayProxyConfig? config;
  final String? errorKey;

  const RelayProxyParseResult({this.config, this.errorKey});
}

const Set<String> _supportedRelayProxySchemes = {'socks5', 'http', 'https'};

RelayProxyParseResult parseRelayProxyUrl(String raw) {
  final trimmed = raw.trim();
  if (trimmed.isEmpty) {
    return const RelayProxyParseResult();
  }

  final normalized = trimmed.contains('://') ? trimmed : 'socks5://$trimmed';
  final uri = Uri.tryParse(normalized);
  if (uri == null || !uri.hasScheme) {
    return const RelayProxyParseResult(errorKey: 'Invalid relay proxy URL');
  }

  final scheme = uri.scheme.toLowerCase();
  if (!_supportedRelayProxySchemes.contains(scheme)) {
    return const RelayProxyParseResult(
      errorKey: 'Unsupported relay proxy scheme',
    );
  }

  if (uri.host.isEmpty || (uri.hasPort && uri.port <= 0)) {
    return const RelayProxyParseResult(errorKey: 'Invalid relay proxy URL');
  }

  String username = '';
  String password = '';
  if (uri.userInfo.isNotEmpty) {
    final sep = uri.userInfo.indexOf(':');
    final rawUser = sep >= 0 ? uri.userInfo.substring(0, sep) : uri.userInfo;
    final rawPass = sep >= 0 ? uri.userInfo.substring(sep + 1) : '';
    try {
      username = Uri.decodeComponent(rawUser);
      password = Uri.decodeComponent(rawPass);
    } catch (_) {
      return const RelayProxyParseResult(errorKey: 'Invalid relay proxy URL');
    }
  }

  return RelayProxyParseResult(
    config: RelayProxyConfig(
      scheme: scheme,
      host: uri.host,
      port: uri.hasPort ? uri.port : null,
      username: username,
      password: password,
    ),
  );
}

bool isRelayProxyConfigured(String raw) {
  return parseRelayProxyUrl(raw).config != null;
}

({String? value, String? errorKey}) buildRelayProxyOption({
  required String server,
  required String username,
  required String password,
}) {
  final trimmedServer = server.trim();
  if (trimmedServer.isEmpty) {
    return (value: '', errorKey: null);
  }

  final parsed = parseRelayProxyUrl(trimmedServer);
  if (parsed.errorKey != null || parsed.config == null) {
    return (value: null, errorKey: parsed.errorKey ?? 'Invalid relay proxy URL');
  }

  final config = parsed.config!;
  final effectiveUser =
      username.trim().isNotEmpty ? username.trim() : config.username;
  final effectivePass =
      password.trim().isNotEmpty ? password.trim() : config.password;

  String authPrefix = '';
  if (effectiveUser.isNotEmpty && effectivePass.isNotEmpty) {
    authPrefix =
        '${Uri.encodeComponent(effectiveUser)}:${Uri.encodeComponent(effectivePass)}@';
  } else if (effectiveUser.isNotEmpty) {
    authPrefix = '${Uri.encodeComponent(effectiveUser)}@';
  } else if (effectivePass.isNotEmpty) {
    authPrefix = ':${Uri.encodeComponent(effectivePass)}@';
  }

  final formattedHost = config.host.contains(':') ? '[${config.host}]' : config.host;
  final portSuffix = config.port != null ? ':${config.port}' : '';
  return (
    value: '${config.scheme}://$authPrefix$formattedHost$portSuffix',
    errorKey: null,
  );
}
