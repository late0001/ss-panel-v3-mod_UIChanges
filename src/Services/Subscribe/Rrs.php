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
 *
 * `proxy-groups` / `rules` / `cfw-bypass` 整份来自同目录的 `rrs-defaults.yaml`
 * （Clash 经典模板，1500 余条规则），面板只负责生成 `proxies` 段和组内节点列表，
 * 不在这里复制规则内容，避免双份维护。
 */
final class Rrs extends Base
{
    /**
     * 模板里组内节点列表的占位符（4 空格缩进，位于各组的 `proxies:` 下）。
     * 替换时按同样 4 空格生成 `- "name"` 行，保证与组内其他成员处于同一序列层级。
     */
    private const NODES_PLACEHOLDER = '    {{NODES}}';

    /** 下发到 `proxies[].name` 的固定节点名（不再使用后台 `node.name`）。 */
    private const NODE_NAME = 'rrs';

    /** 模板路径；缺失或不可读时退回单组 `MATCH,PROXY` 的极简配置。 */
    private static function templatePath(): string
    {
        return __DIR__ . DIRECTORY_SEPARATOR . 'rrs-defaults.yaml';
    }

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
            // DNS 只给 DoH：服务端当前不转发裸 UDP（UDP 流会被显式拒绝），
            // 留 `udp://1.1.1.1:53` 只会让每次冷启动的首个查询先白等一次超时才回落。
            // bootstrap 给字面 IP，避免「解析 DoH 域名又要先解析」的环。
            'dns:',
            '  upstreams:',
            '    - address: https://cloudflare-dns.com/dns-query',
            '      bootstrap: [1.1.1.1, 1.0.0.1]',
            '    - address: https://dns.google/dns-query',
            '      bootstrap: [8.8.8.8, 8.8.4.4]',
            '  timeout_ms: 15000',
            '  upstream_timeout_ms: 8000',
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

        return implode(PHP_EOL, $lines) . PHP_EOL
            . self::renderTail(array_column($entries, 'name'));
    }

    /**
     * 渲染模板尾部：组内节点列表按实际节点名展开，其余（rules / cfw-bypass）原样照搬。
     *
     * @param  list<string>  $names
     */
    private static function renderTail(array $names): string
    {
        $template = @file_get_contents(self::templatePath());

        if ($template !== false && $template !== '') {
            // 模板可能被 Windows 侧 checkout 成 CRLF，统一成 LF 再下发（profile 是给 core 解析的纯文本）。
            $template = str_replace(["\r\n", "\r"], "\n", $template);
        }

        if ($template === false || $template === '') {
            // 模板丢了也不能让订阅整体不可用：至少给一条能拨号的兜底配置。
            $lines = ['proxy-groups:', '  - name: PROXY', '    type: select', '    proxies:'];

            foreach ($names as $name) {
                $lines[] = '      - ' . self::quote($name);
            }

            $lines[] = 'rules:';
            $lines[] = '  - MATCH,PROXY';

            return implode(PHP_EOL, $lines) . PHP_EOL;
        }

        $rendered = [];

        foreach ($names as $name) {
            $rendered[] = '    - ' . self::quote($name);
        }

        $replacement = implode(PHP_EOL, $rendered);

        return str_replace(
            self::NODES_PLACEHOLDER,
            $replacement,
            $template
        );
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
                // 节点名固定为 `rrs`：客户端界面上统一成一个名字，不把后台 node.name 带出去。
                // 多节点时仍走 uniqueName 兜底（`rrs #2`…），避免 YAML 内重名让组/规则指错。
                'name' => self::uniqueName(self::NODE_NAME, $used),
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
