<?php

declare(strict_types=1);

namespace App\Services\Subscribe;

use App\Services\Subscribe;
use const PHP_EOL;

/**
 * 本仓库自有订阅（`/sub/{token}/rrs`）：**直接下发一份 Clash 兼容的 profile YAML**。
 *
 * Android 可原样导入为配置，Windows 托盘从 `proxies` 提取 `type: rrs` 节点。
 * 节点的 REALITY 参数与 {@see Vless::realityParams()} 一致；响应格式固定为 YAML，
 * 不根据 Accept 或 format 查询参数切换格式。
 */
final class Rrs extends Base
{
    /**
     * 下发时默认写进 `cfw-bypass` 的条目（沿用 Clash for Windows 的写法）。
     *
     * core 里 bypass 优先于 `rules`：命中的域名/IP 一律直连，不占隧道槽位，
     * 国内的 QQ / 网易云音乐与回环、内网地址本来也没必要绕一圈。
     */
    private const DEFAULT_BYPASS = [
        'qq.com',
        'music.163.com',
        '*.music.126.net',
        'localhost',
        '127.*',
        '10.*',
        '172.16.*',
        '172.17.*',
        '172.18.*',
        '172.19.*',
        '172.20.*',
        '172.21.*',
        '172.22.*',
        '172.23.*',
        '172.24.*',
        '172.25.*',
        '172.26.*',
        '172.27.*',
        '172.28.*',
        '172.29.*',
        '172.30.*',
        '172.31.*',
        '192.168.*',
        '<local>',
    ];

    public function getContent($user): string
    {
        $entries = self::entries($user);

        if ($entries === []) {
            return '# 没有可下发的 REALITY 节点' . PHP_EOL;
        }

        $lines = [
            '# rrs 订阅：由面板生成，客户端应原样落盘（YAML 只由 core 解析一次）',
            'mode: rule',
            // 单腿多流复用：一次 REALITY 握手承载多条业务流（老客户端不认识就直接忽略）。
            // `mux_endpoints` 保持 1：一条常驻连接就够，端点数超过并发流数只会白占服务端连接。
            'app:',
            '  multipath: 1',
            '  mux: true',
            '  mux_endpoints: 1',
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

        // bypass 必须在 rules 之前生效（core 侧同样优先），命中即直连。
        $lines[] = 'cfw-bypass:';

        foreach (self::DEFAULT_BYPASS as $entry) {
            $lines[] = '  - ' . self::quote($entry);
        }

        $lines[] = 'rules:';
        $lines[] = '  - MATCH,PROXY';

        return implode(PHP_EOL, $lines) . PHP_EOL;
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
