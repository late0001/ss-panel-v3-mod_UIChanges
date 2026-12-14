<?php

declare(strict_types=1);

namespace App\Services\Subscribe;

use App\Services\Subscribe;
use const PHP_EOL;

/**
 * 本仓库自有订阅（`/sub/{token}/rrs`）：**直接下发一份 Clash 兼容的 profile YAML**。
 *
 * 分工沿 Clash 那套：订阅就是一个 provider，面板把整份配置交给客户端，客户端原样
 * 落盘，YAML 只在 `mobile-core::RawConfig` 里解析一次 —— 客户端不再"JSON 拆成结构
 * 再拼回 YAML"。节点写成 `proxies: type: rrs`（Clash 风格内联节点），REALITY 参数
 * 与 {@see Vless::realityParams()} 完全一致。
 *
 * 兼容：老客户端（Windows 托盘）带 `Accept: application/json` 时仍拿到原来的
 * `{"nodes":[...]}`，见 {@see self::legacyJsonRequested()}。
 */
final class Rrs extends Base
{
    public function getContent($user): string
    {
        $entries = self::entries($user);

        if ($entries === []) {
            return '# 没有可下发的 REALITY 节点' . PHP_EOL;
        }

        $lines = [
            '# rrs 订阅：由面板生成，客户端应原样落盘（YAML 只由 core 解析一次）',
            'mode: rule',
            'proxies:',
        ];

        foreach ($entries as $entry) {
            $lines[] = '  - name: ' . self::quote($entry['name']);
            $lines[] = '    type: rrs';
            $lines[] = '    server: ' . self::quote($entry['server']);
            $lines[] = '    port: ' . $entry['port'];
            $lines[] = '    uuid: ' . self::quote($entry['uuid']);
            $lines[] = '    publicKey: ' . self::quote($entry['publicKey']);

            if ($entry['ed25519PublicKey'] !== '') {
                $lines[] = '    ed25519PublicKey: ' . self::quote($entry['ed25519PublicKey']);
            }

            if ($entry['shortId'] !== '') {
                $lines[] = '    shortId: ' . self::quote($entry['shortId']);
            }

            $lines[] = '    serverName: ' . self::quote($entry['serverName']);

            if ($entry['fingerprint'] !== '') {
                $lines[] = '    fingerprint: ' . self::quote($entry['fingerprint']);
            }
        }

        // 分组用 select：多个节点时客户端界面上能切，单节点也无害。
        $lines[] = 'proxy-groups:';
        $lines[] = '  - name: PROXY';
        $lines[] = '    type: select';
        $lines[] = '    proxies:';

        foreach ($entries as $entry) {
            $lines[] = '      - ' . self::quote($entry['name']);
        }

        $lines[] = 'rules:';
        $lines[] = '  - MATCH,PROXY';

        return implode(PHP_EOL, $lines) . PHP_EOL;
    }

    /** 老客户端的 JSON 形态，字段与 `Subscription.parseJson` 一一对应。 */
    public static function jsonContent($user): string
    {
        $nodes = [];

        foreach (self::entries($user) as $entry) {
            $nodes[] = [
                'name' => $entry['name'],
                'server' => $entry['server'] . ':' . $entry['port'],
                'uuid' => $entry['uuid'],
                'publicKey' => $entry['publicKey'],
                'ed25519PublicKey' => $entry['ed25519PublicKey'],
                'shortId' => $entry['shortId'],
                'serverName' => $entry['serverName'],
            ];
        }

        return json_encode(
            ['nodes' => $nodes],
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
        ) ?: '{"nodes":[]}';
    }

    /** `Accept` 明确要 JSON 的客户端（Windows 托盘）继续拿老格式。 */
    public static function legacyJsonRequested(): bool
    {
        $accept = strtolower((string) ($_SERVER['HTTP_ACCEPT'] ?? ''));

        return str_contains($accept, 'application/json');
    }

    /**
     * 节点 → 可直接写进 YAML 的字段集合；凭据不完整的节点在这里就丢掉
     * （写进配置只会让客户端在拨号时才发现问题）。
     *
     * @return list<array{name: string, server: string, port: int, uuid: string,
     *     publicKey: string, ed25519PublicKey: string, shortId: string,
     *     serverName: string, fingerprint: string}>
     */
    private static function entries($user): array
    {
        $entries = [];
        $used = [];

        foreach (Subscribe::getUserNodes($user) as $node_raw) {
            $params = Vless::realityParams($node_raw, $user);

            if ($params === null) {
                continue;
            }

            // core 的 `server` 只认主机名/IP（端口单独一个字段），IPv6 这种带冒号的先跳过。
            $host = trim($params['host'], '[]');

            if ($host === '' || str_contains($host, ':') || $params['port'] < 1 || $params['port'] > 65535) {
                continue;
            }

            if (! self::isHex($params['public_key'], 64)) {
                continue;
            }

            $entries[] = [
                'name' => self::uniqueName((string) $params['name'], $used),
                'server' => $host,
                'port' => (int) $params['port'],
                'uuid' => (string) $params['uuid'],
                'publicKey' => (string) $params['public_key'],
                'ed25519PublicKey' => self::isHex($params['ed25519_public_key'], 64)
                    ? (string) $params['ed25519_public_key'] : '',
                'shortId' => self::isHex($params['short_id'], 16) ? (string) $params['short_id'] : '',
                'serverName' => (string) $params['server_name'],
                'fingerprint' => (string) $params['fingerprint'],
            ];
        }

        return $entries;
    }

    /** 同名节点在配置里必须能区分，否则分组/规则会指错。 */
    private static function uniqueName(string $name, array &$used): string
    {
        $name = trim($name) === '' ? 'rrs-node' : trim($name);
        $candidate = $name;
        $suffix = 2;

        while (isset($used[$candidate])) {
            $candidate = $name . ' #' . $suffix++;
        }

        $used[$candidate] = true;

        return $candidate;
    }

    /** 名字是唯一会被写进 YAML 的自由文本，统一加双引号并转义。 */
    private static function quote(string $text): string
    {
        return '"' . str_replace(['\\', '"'], ['\\\\', '\\"'], $text) . '"';
    }

    private static function isHex(string $value, int $length): bool
    {
        return strlen($value) === $length && ctype_xdigit($value);
    }
}
