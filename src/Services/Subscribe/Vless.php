<?php

declare(strict_types=1);

namespace App\Services\Subscribe;

use App\Services\Subscribe;
use function http_build_query;
use function implode;
use function json_decode;
use function rawurlencode;
use function trim;
use const PHP_EOL;

/**
 * VLESS + REALITY 订阅（sort = 12）。
 *
 * 节点参数约定在节点自定义配置（custom_config）里：
 *
 * ```json
 * {
 *   "port": 18443,
 *   "reality_public_key": "<x25519 公钥，64 位 hex>",
 *   "reality_short_id": "<16 位 hex，可留空>",
 *   "reality_server_name": "www.microsoft.com",
 *   "ed25519_public_key": "<64 位 hex，可选>",
 *   "flow": "xtls-rprx-vision",
 *   "fingerprint": "chrome"
 * }
 * ```
 *
 * UUID 用面板用户自带的 `uuid` 字段，不另存。
 */
final class Vless extends Base
{
    public function getContent($user): string
    {
        $links = [];

        foreach (Subscribe::getUserNodes($user) as $node_raw) {
            $params = self::realityParams($node_raw, $user);

            if ($params === null) {
                continue;
            }

            $query = http_build_query([
                'encryption' => 'none',
                'security' => 'reality',
                'sni' => $params['server_name'],
                'fp' => $params['fingerprint'],
                'pbk' => $params['public_key'],
                'sid' => $params['short_id'],
                'type' => 'tcp',
                'headerType' => 'none',
                'flow' => $params['flow'],
            ]);

            $links[] = 'vless://' . $params['uuid']
                . '@' . $params['host'] . ':' . $params['port']
                . '?' . $query
                . '#' . rawurlencode($params['name']);
        }

        return $links === [] ? '' : implode(PHP_EOL, $links) . PHP_EOL;
    }

    /**
     * 把一个节点翻译成 REALITY 参数；返回 null 表示它不该出现在 VLESS 订阅里
     * （sort 不是 12，或缺 UUID / 缺公钥）。
     */
    public static function realityParams($node_raw, $user): ?array
    {
        if ((int) $node_raw->sort !== 12) {
            return null;
        }

        $config = json_decode((string) $node_raw->custom_config, true) ?: [];

        $uuid = trim((string) ($user->uuid ?? ''));
        $public_key = trim((string) ($config['reality_public_key'] ?? ''));

        if ($uuid === '' || $public_key === '') {
            return null;
        }

        $port = (int) ($config['port']
            ?? $config['offset_port_user']
            ?? $config['offset_port_node']
            ?? 443);

        return [
            'name' => (string) $node_raw->name,
            'host' => (string) $node_raw->server,
            'port' => $port > 0 ? $port : 443,
            'uuid' => $uuid,
            'public_key' => $public_key,
            'short_id' => trim((string) ($config['reality_short_id'] ?? '')),
            'server_name' => trim((string) ($config['reality_server_name'] ?? '')) ?: 'www.microsoft.com',
            'ed25519_public_key' => trim((string) ($config['ed25519_public_key'] ?? '')),
            'flow' => trim((string) ($config['flow'] ?? '')) ?: 'xtls-rprx-vision',
            'fingerprint' => trim((string) ($config['fingerprint'] ?? '')) ?: 'chrome',
        ];
    }
}
