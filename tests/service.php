<?php

declare(strict_types=1);

use AuthZero\Action;
use AuthZero\Decisions;
use AuthZero\Entity;
use AuthZero\Http\Request;
use AuthZero\Http\Response;
use AuthZero\Internal\Encoding;
use AuthZero\Internal\Jwt;
use AuthZero\Internal\PublicKey;
use AuthZero\Management;
use AuthZero\MemoryStore;
use AuthZero\Problem;
use AuthZero\Question;
use AuthZero\Service;

$bearer = static fn (string $value): array => ['access_token' => $value, 'token_type' => 'Bearer', 'expires_in' => 300, 'scope' => 'a b'];
$options = static fn (FakeIssuer $f, mixed ...$change): array => [...['issuer' => ISSUER, 'clientId' => 'reports', 'clientSecret' => 'pa55word', 'http' => $f->http(...), 'now' => $f->now(...)], ...$change];
$read = static function (string $token, array $jwk): Jwt {
    $t = Jwt::parse($token);
    same(true, $t->signedBy(PublicKey::read($jwk)));
    return $t;
};

Tests::test('a service gets a token and keeps it', static function () use ($bearer, $options): void {
    $f = new FakeIssuer();
    $f->answer = $bearer('first');
    $s = new Service(...$options($f, resource: API, scopes: ['a', 'b']));
    for ($i = 0; $i < 50; $i++) {
        same('first', $s->token()->value());
    }
    same(1, $f->hits['/token']);
    same('reports:pa55word', base64_decode(explode(' ', $f->sent->headers['authorization'])[1]));
    same(['grant_type' => 'client_credentials', 'resource' => API, 'scope' => 'a b'], $f->form);
    $f->answer = $bearer('second');
    $f->at += 239;
    same('first', $s->token()->value());
    $f->at += 1;
    $next = $s->token();
    same(['second', 'Bearer', ['a', 'b'], $f->at + 300], [$next->value(), $next->type, $next->scopes, $next->expiresAt->getTimestamp()]);
});

Tests::test('services with one store share a token that only they can read', static function () use ($options): void {
    $f = new FakeIssuer();
    $f->answer = ['access_token' => 'a-secret-token', 'token_type' => 'DPoP', 'expires_in' => 300];
    $store = new MemoryStore($f->now(...));
    $spy = new class ($store) implements AuthZero\Store {
        public string $written = '';

        public function __construct(private AuthZero\Store $store)
        {
        }

        public function get(string $key): ?string
        {
            return $this->store->get($key);
        }

        public function set(string $key, string $value, int $seconds): void
        {
            $this->written .= "{$key} {$value} " . base64_decode($value) . "\n";
            $this->store->set($key, $value, $seconds);
        }

        public function add(string $key, int $seconds): bool
        {
            return $this->store->add($key, $seconds);
        }

        public function remove(string $key): void
        {
            $this->store->remove($key);
        }
    };
    $headers = static fn (mixed ...$change): array => (new Service(...$options($f, ...['store' => $spy, 'dpop' => true, ...$change])))->headers('GET', API);
    [$first, $second] = [$headers(), $headers()];
    same(1, $f->hits['/token']);
    same(Jwt::parse($first['dpop'])->header['jwk'], Jwt::parse($second['dpop'])->header['jwk']);
    same([false, false, true], [str_contains($spy->written, 'a-secret-token'), str_contains($spy->written, 'PRIVATE KEY'), str_contains($spy->written, ':token:')]);
    $headers(clientSecret: 'another');
    same(2, $f->hits['/token']);
    $headers(clientId: 'others');
    same(3, $f->hits['/token']);
});

Tests::test('a service signs with its key', static function () use ($options, $read): void {
    $f = new FakeIssuer();
    $private = newJwk('ES256') + ['kid' => 'key-1'];
    $f->answer = ['access_token' => 'bound', 'token_type' => 'DPoP', 'expires_in' => 300];
    $s = new Service(...$options($f, clientSecret: null, privateKey: $private, dpop: true));
    $headers = $s->headers('PUT', API . '/a%20b?x=1');
    $assertion = $read($f->form['client_assertion'], $private);
    same(['JWT', 'key-1'], [$assertion->header['typ'], $assertion->header['kid']]);
    same(true, strlen($assertion->claims['jti']) > 20);
    $rest = $assertion->claims;
    unset($rest['jti']);
    same(['iss' => 'reports', 'sub' => 'reports', 'aud' => ISSUER, 'iat' => $f->at, 'exp' => $f->at + 60], $rest);
    same('reports', $f->form['client_id']);
    same(false, isset($f->sent->headers['authorization']));
    $jwk = Jwt::parse($f->sent->headers['dpop'])->header['jwk'];
    same(['kty', 'crv', 'x', 'y'], array_keys($jwk));
    $first = $read($f->sent->headers['dpop'], $jwk)->claims;
    same(['POST', ISSUER . '/token', false], [$first['htm'], $first['htu'], isset($first['ath'])]);
    $second = $read($headers['dpop'], $jwk)->claims;
    same('DPoP bound', $headers['authorization']);
    same(['PUT', API . '/a%20b', Encoding::hash('bound')], [$second['htm'], $second['htu'], $second['ath']]);
});

Tests::test('no token is an error', static function () use ($bearer, $options): void {
    $f = new FakeIssuer();
    $s = new Service(...$options($f));
    [$f->answer, $f->status] = [['error' => 'invalid_client', 'error_description' => 'No.'], 401];
    $e = fails(Problem::class, static fn () => $s->token());
    same([401, 'invalid_client', 'No.', 'invalid_client'], [$e->status, $e->problemCode, $e->detail, $e->getCode()]);
    $f->status = 200;
    foreach ([['token_type' => 'DPoP'], ['access_token' => null], ['access_token' => ''], ['expires_in' => null], ['expires_in' => -1], ['expires_in' => '300'], ['expires_in' => 1e300], ['scope' => ['a']]] as $change) {
        $f->answer = [...$bearer('a-secret-token'), ...$change];
        $e = fails(RuntimeException::class, static fn () => $s->token(), json_encode($change), 'without a usable token');
        same(false, shows($e, 'a-secret-token'), 'the token in the error');
    }
    foreach ([['clientId' => ''], ['clientSecret' => null], ['issuer' => 'http://north.example.com'], ['privateKey' => 'x']] as $change) {
        fails(InvalidArgumentException::class, static fn () => new Service(...$options($f, ...$change)), json_encode($change));
    }
});

Tests::test('nothing shows a secret', static function () use ($bearer, $options): void {
    $f = new FakeIssuer();
    $f->answer = $bearer('a-secret-token');
    $private = newPem(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
    FakeIssuer::$current = $f;
    $outside = ['http' => static fn (Request $r): Response => FakeIssuer::$current->http($r), 'now' => static fn (): int => START];
    $withSecret = new Service(...$options($f, ...$outside));
    $withKey = new Service(...$options($f, ...['clientSecret' => null, 'privateKey' => $private, 'dpop' => false, ...$outside]));
    $tokens = [$withSecret->token(), $withKey->token()];
    $request = new Request('GET', API, ['authorization' => 'Bearer a-secret-token'], 'pa55word');
    foreach ([$withSecret, $withKey, $tokens, $request, new Response(200, [], 'a-secret-token')] as $value) {
        ob_start();
        var_dump($value);
        $shown = ob_get_clean() . print_r($value, true) . json_encode($value instanceof Request || $value instanceof Response ? null : $value);
        foreach (['pa55word', 'a-secret-token', substr($private, 40, 40)] as $secret) {
            same(false, str_contains($shown, $secret), get_debug_type($value) . ' ' . substr($secret, 0, 8));
        }
    }
    fails(Exception::class, static fn () => serialize($tokens));
    $e = fails(InvalidArgumentException::class, static fn () => new Service(...$options($f, clientSecret: 'pa55word', privateKey: $private)));
    same(false, shows($e, 'pa55word'));
});

Tests::test('decisions', static function () use ($bearer, $options): void {
    $f = new FakeIssuer();
    $said = ['view' => ['decision' => true, 'context' => ['reason' => 'role_grants_action']], 'edit' => ['decision' => false], 'text' => ['decision' => 'true'], 'nothing' => [], 'list' => ['decision' => true, 'context' => ['a']]];
    $calls = 0;
    $f->respond = static function (string $path, Request $r) use (&$calls, $said, $bearer): Response {
        if ($path === '/token') {
            return json($bearer('first'));
        }
        $calls++;
        same('Bearer first', $r->headers['authorization']);
        $body = json_decode($r->body, true);
        if (isset($body['evaluations'])) {
            return json(['evaluations' => [$said['view'], $said['edit']]]);
        }
        return $body['action']['name'] === 'broken' ? json(['decision' => true], 500) : json($said[$body['action']['name']]);
    };
    $d = new Decisions(...$options($f));
    $ask = static fn (string $name): Question => new Question(new Entity('user', 'user-1'), new Action($name), new Entity('document', 'a'));
    $view = $d->evaluate($ask('view'));
    same([true, ['reason' => 'role_grants_action']], [$view->allowed, $view->context]);
    same('{"subject":{"type":"user","id":"user-1"},"action":{"name":"view"},"resource":{"type":"document","id":"a"}}', $f->sent->body);
    $edit = $d->evaluate($ask('edit'));
    same([false, []], [$edit->allowed, $edit->context]);
    foreach (['text', 'nothing', 'list', 'broken'] as $name) {
        fails(RuntimeException::class, static fn () => $d->evaluate($ask($name)), $name);
    }
    same([true, false], array_map(static fn ($x): bool => $x->allowed, $d->evaluateAll([$ask('view'), $ask('edit')])));
    fails(RuntimeException::class, static fn () => $d->evaluateAll([$ask('view'), $ask('edit'), $ask('view')]), '', 'no decision');
    $was = $calls;
    same([], $d->evaluateAll([]));
    same($was, $calls);
});

Tests::test('the management API', static function () use ($options): void {
    $f = new FakeIssuer();
    [$tokens, $refused] = [0, 0];
    $f->respond = static function (string $path, Request $r) use (&$tokens, &$refused): Response {
        if ($path === '/token') {
            return json(['access_token' => 'token-' . ++$tokens, 'token_type' => 'DPoP', 'expires_in' => 300]);
        }
        if (!isset($r->headers['dpop']) || $r->headers['authorization'] === 'DPoP token-1') {
            $refused++;
            return new Response(401);
        }
        if ($path === '/api/v1/missing') {
            return json(['title' => 'Not Found', 'status' => 404, 'code' => 'not_found', 'detail' => 'There is no such application.'], 404, ['Retry-After' => '7']);
        }
        if ($path === '/api/v1/invalid') {
            return json(['code' => 'invalid', 'problems' => [['at' => '/a', 'message' => 'too long'], ['at' => '/b', 'message' => 'missing']]], 422);
        }
        if ($path === '/api/v1/text') {
            return new Response(200, [], '<html>');
        }
        return $r->method === 'DELETE' ? new Response(204) : json(['name' => json_decode($r->body, true)['name'] ?? $r->body]);
    };
    $m = new Management(...$options($f));
    same(['name' => 'north'], $m->call('POST', '/applications?limit=2', ['name' => 'north']));
    same(ISSUER . '/api/v1/applications?limit=2', $f->sent->address);
    same([2, 1], [$tokens, $refused]);
    same(['name' => '{}'], $m->call('POST', '/applications', []));
    $e = fails(Problem::class, static fn () => $m->call('GET', '/missing'));
    same([404, 'not_found', 7, '404 not_found: There is no such application.'], [$e->status, $e->problemCode, $e->retryAfter, $e->getMessage()]);
    same('/a: too long; /b: missing', fails(Problem::class, static fn () => $m->call('GET', '/invalid'))->detail);
    fails(RuntimeException::class, static fn () => $m->call('GET', '/text'), '', 'not the expected JSON');
    same(null, $m->call('DELETE', '/applications/north'));
    foreach (['applications', '/', '/applications/', '/applications//mcp', '/applications/..', '/applications/%2E%2e/x', '/applications/.?a=b'] as $path) {
        fails(InvalidArgumentException::class, static fn () => $m->call('GET', $path), $path);
    }
    fails(InvalidArgumentException::class, static fn () => $m->call('GET', "/applications\r\nx: y"));
    fails(InvalidArgumentException::class, static fn () => $m->call("GET\r\nx: y", '/applications'));
    foreach (['', '.', '..'] as $key) {
        fails(InvalidArgumentException::class, static fn () => $m->mcpServers('north')->delete($key), $key);
    }
    new Management(clientId: 'a', clientSecret: 'b');
});

Tests::test('a tool keeps its empty objects', static function () use ($options): void {
    $f = new FakeIssuer();
    $source = '{"name":"get_order","input":{},"steps":[],"limit":1.0}';
    $bodies = [];
    $f->respond = static function (string $path, Request $r) use (&$bodies, $source): Response {
        if ($path === '/token') {
            return json(['access_token' => 'a', 'token_type' => 'DPoP', 'expires_in' => 300]);
        }
        $bodies[] = "{$r->method} {$path} {$r->body}";
        return $r->method === 'GET' ? new Response(200, [], "{\"source\":{$source}}") : json(['version' => 3]);
    };
    $servers = (new Management(...$options($f)))->mcpServers('north');
    $servers->publish('support', 'a/b', $servers->draft('a/b', 'getOrder'));
    $base = '/api/v1/applications/north/relay';
    same([
        "GET {$base}/routes/a%2Fb/api-description/operations/getOrder ",
        "POST {$base}/mcp-servers/support/tools/get_order/versions {\"route\":\"a/b\",\"source\":{$source}}",
        "PUT {$base}/mcp-servers/support/tools/get_order/publication {\"version\":3}",
    ], $bodies);
});
