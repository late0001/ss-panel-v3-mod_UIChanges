<?php

declare(strict_types=1);

namespace App\Services\Subscribe;

use App\Services\Subscribe;
use function json_encode;
use const JSON_UNESCAPED_SLASHES;
use const JSON_UNESCAPED_UNICODE;

/**
 * 本仓库自有订阅格式（`{"nodes":[...]}`），字段与移动端 `Subscription.parseJson` 一一对应。
 *
 * 相比 `vless://` 行，这里能带上 `ed25519PublicKey`，客户端导入时不会因为缺它而标
 * 「⚠1」；节点参数约定与 {@see Vless::realityParams()} 完全相同。
 */
final class Rrs extends Base
{
    public function getContent($user): string
    {
        $nodes = [];

        foreach (Subscribe::getUserNodes($user) as $node_raw) {
            $params = Vless::realityParams($node_raw, $user);

            if ($params === null) {
                continue;
            }

            $nodes[] = [
                'name' => $params['name'],
                'server' => $params['host'] . ':' . $params['port'],
                'uuid' => $params['uuid'],
                'publicKey' => $params['public_key'],
                'ed25519PublicKey' => $params['ed25519_public_key'],
                'shortId' => $params['short_id'],
                'serverName' => $params['server_name'],
            ];
        }

        return json_encode(
            ['nodes' => $nodes],
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
        ) ?: '{"nodes":[]}';
    }
}
