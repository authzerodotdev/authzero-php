<?php

declare(strict_types=1);

require __DIR__ . '/support.php';

use AuthZero\Action;
use AuthZero\Decisions;
use AuthZero\Entity;
use AuthZero\Http\Curl;
use AuthZero\Http\Request;
use AuthZero\Http\Response;
use AuthZero\Management;
use AuthZero\Problem;
use AuthZero\Question;
use AuthZero\Service;
use AuthZero\Verifier;
use AuthZero\Webhooks;

$file = getenv('AUTHZERO_TEST_SERVER');
if ($file === false || $file === '') {
    echo "skipped: AUTHZERO_TEST_SERVER is not set\n";
    exit(0);
}
$s = json_decode(file_get_contents($file), true, flags: JSON_THROW_ON_ERROR);
$http = new Curl([CURLOPT_CONNECT_TO => ["::{$s['address']}"], CURLOPT_CAINFO_BLOB => $s['certificate'], CURLOPT_PROXY => '']);
$base = ['issuer' => $s['issuer'], 'http' => $http, 'resource' => $s['audience'], 'scopes' => ['invoices:read']];
$withSecret = [...$base, 'clientId' => $s['with_secret']['client_id'], 'clientSecret' => $s['with_secret']['client_secret']];
$withKey = [...$base, 'clientId' => $s['with_key']['client_id'], 'privateKey' => $s['with_key']['private_key']];
$bound = [...$withKey, 'resource' => $s['strict_audience'], 'dpop' => true];
$console = $s['console'];
$management = static fn (): Management => new Management(clientId: $console['client_id'], privateKey: $console['private_key'], issuer: $console['issuer'], http: $http);
$question = static fn (array $q): Question => new Question(
    new Entity($q['subject']['type'], $q['subject']['id']),
    new Action($q['action']['name']),
    new Entity($q['resource']['type'], $q['resource']['id']),
    $q['context'],
);

Tests::test('tokens', static function () use ($s, $http, $withSecret, $withKey, $bound): void {
    foreach ([
        ['with a secret', $withSecret, 'invoices:read', 200],
        ['with a key', $withKey, 'invoices:read', 200],
        ['bound', $bound, 'invoices:read', 200],
        ['without the scope', $withSecret, 'invoices:write', 403],
    ] as [$name, $options, $scope, $status]) {
        $strict = $options['dpop'] ?? false;
        $v = new Verifier(issuer: $s['issuer'], audience: $options['resource'], requireDPoP: $strict, http: $http);
        $address = "{$options['resource']}/invoices?page=2";
        $headers = (new Service(...$options))->headers('GET', $address);
        try {
            $token = $v->verifyRequest('GET', $address, $headers, [$scope]);
            same([200, $options['clientId'], $strict], [$status, $token->clientId, $token->keyThumbprint !== ''], $name);
        } catch (AuthZero\Refusal $e) {
            same($status, $v->refusal($e, [$scope], $headers)->status, $name);
        }
    }
    $e = fails(Problem::class, static fn () => (new Service(...[...$withSecret, 'clientSecret' => 'wrong']))->token());
    same([401, 'invalid_client'], [$e->status, $e->problemCode]);
});

Tests::test('opaque tokens', static function () use ($s, $http, $withSecret): void {
    $token = (new Service(...[...$withSecret, 'resource' => $s['opaque_audience']]))->token()->value();
    same(false, str_contains($token, '.'));
    $asked = 0;
    $counted = static function (Request $r) use ($http, &$asked): Response {
        $asked += str_ends_with($r->address, '/introspect') ? 1 : 0;
        return $http($r);
    };
    $v = new Verifier(issuer: $s['issuer'], audience: $s['opaque_audience'], clientId: $s['reader']['client_id'], clientSecret: $s['reader']['client_secret'], http: $counted);
    for ($i = 0; $i < 2; $i++) {
        same($withSecret['clientId'], $v->verify($token, ['invoices:read'])->clientId);
    }
    same(1, $asked);
    same('invalid_token', codeOf(static fn () => $v->verify("{$token}x")));
    same('invalid_token', codeOf(static fn () => (new Verifier(issuer: $s['issuer'], audience: $s['opaque_audience'], http: $http))->verify($token)));
});

Tests::test('decisions', static function () use ($s, $http, $withSecret, $question): void {
    $d = new Decisions(issuer: $s['issuer'], clientId: $withSecret['clientId'], clientSecret: $withSecret['clientSecret'], http: $http);
    same(true, $d->evaluate($question($s['allowed']))->allowed);
    same(false, $d->evaluate($question($s['denied']))->allowed);
    same([false, true], array_map(static fn ($x): bool => $x->allowed, $d->evaluateAll([$question($s['denied']), $question($s['allowed'])])));
    fails(RuntimeException::class, static fn () => $d->evaluate(new Question(new Entity('', ''), new Action(''), new Entity('', ''))));
});

Tests::test('management', static function () use ($console, $management): void {
    $m = $management();
    $path = "/applications/{$console['application']}/tenants";
    $made = $m->call('POST', $path, ['name' => 'from-the-php-sdk']);
    same('from-the-php-sdk', $m->call('GET', "{$path}/{$made['id']}")['name']);
    $m->call('DELETE', "{$path}/{$made['id']}");
    $e = fails(Problem::class, static fn () => $m->call('GET', "{$path}/{$made['id']}"));
    same([404, 'tenant_not_found'], [$e->status, $e->problemCode]);
});

Tests::test('MCP servers', static function () use ($s, $console, $management): void {
    $m = $management();
    $servers = $m->mcpServers($console['application']);
    $m->call('POST', "/applications/{$console['application']}/relay/routes", ['key' => 'php-orders', 'server' => 'https://orders.example', 'token' => ['api' => $s['audience'], 'scopes' => ['invoices:read']]]);
    same(['get_order'], array_column($servers->describeApi('php-orders', $s['openapi'])['operations'], 'tool'));
    $made = $servers->create(['key' => 'php-support', 'name' => 'Support', 'plans' => [['route' => 'php-orders', 'operations' => ['getOrder']]]]);
    same("{$s['issuer']}/mcp/php-support", $made['url']);
    $source = $servers->draft('php-orders', 'getOrder');
    same([], $servers->check('php-orders', $source)['problems']);
    $better = clone $source;
    $better->says = 'One order with its state. Use it when the number is known.';
    foreach ([[$source, 1], [$better, 2], [$better, 2]] as [$next, $version]) {
        $tool = $servers->publish('php-support', 'php-orders', $next);
        same([$version, $version, $next->says], [$tool['published_version'], $tool['latest_version'], $tool['says']]);
    }
    same($source->says, $servers->version('php-support', 'get_order', 1)->says);
    $e = fails(Problem::class, static fn () => $servers->publish('php-support', 'php-orders', ['name' => 'get_order']));
    same(['invalid_tool', true], [$e->problemCode, str_starts_with($e->detail, '/language: ')]);
    fails(InvalidArgumentException::class, static fn () => $servers->publish('php-support', 'php-orders', []));
    $servers->allow('php-support', 'php-orders', ['read']);
    $changed = $servers->change('php-support', ['paused' => true, 'plans' => []]);
    same([true, [], 'Support', 1, 'open'], [$changed['paused'], $changed['plans'], $changed['name'], count($changed['routes']), $changed['tools'][0]['state']]);
    same([], $servers->plans('php-support'));
    $e = fails(Problem::class, static fn () => $servers->forgetPlan('php-support', 'a/b'));
    same('mcp_plan_not_found', $e->problemCode);
    $servers->disallow('php-support', 'php-orders');
    $servers->unpublish('php-support', 'get_order');
    $servers->deleteTool('php-support', 'get_order');
    same([], $servers->get('php-support')['tools']);
    $servers->delete('php-support');
    same([], $servers->list());
});

Tests::test('webhooks', static function () use ($s, $http): void {
    same(true, count($s['deliveries']) > 0);
    foreach ($s['deliveries'] as $d) {
        $w = new Webhooks(keys: $d['keys'] ?? [], keySet: $d['key_set'] ?? null, http: $http, now: static fn (): int => $d['now']);
        for ($i = 1; $i < $d['times']; $i++) {
            $w->verify($d['headers'], $d['body']);
        }
        same($d['want'], codeOf(static fn () => $w->verify($d['headers'], $d['body'])), $d['name']);
    }
});

Tests::test('a server with another certificate is refused', static function () use ($s): void {
    $plain = new Curl([CURLOPT_CONNECT_TO => ["::{$s['address']}"], CURLOPT_PROXY => '', CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0]);
    fails(RuntimeException::class, static fn () => $plain(new Request('GET', $s['issuer'])), 'an unknown certificate', 'could not be asked');
    $known = new Curl([CURLOPT_CONNECT_TO => ["::{$s['address']}"], CURLOPT_PROXY => '', CURLOPT_CAINFO_BLOB => $s['certificate']]);
    fails(RuntimeException::class, static fn () => $known(new Request('GET', 'https://another.example')), 'another name', 'could not be asked');
});

Tests::end();
