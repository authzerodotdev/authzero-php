<?php

declare(strict_types=1);

use AuthZero\Algorithm;
use AuthZero\Http\Headers;
use AuthZero\Internal\Encoding;
use AuthZero\Internal\Keep;
use AuthZero\Internal\PublicKey;
use AuthZero\MemoryStore;
use AuthZero\Problem;
use AuthZero\Verifier;

Tests::test('a verified token says who calls', static function (): void {
    $f = new FakeIssuer();
    $token = $f->token([
        'tenant_id' => 'tenant-1',
        'entitlements' => ['invoices:read'],
        'aud' => ['https://other.example.com', API],
        'act' => ['sub' => 'agent-1', 'act' => ['sub' => 'agent-2']],
        'authorization_details' => [['type' => 'payment', 'amount' => 12.5]],
    ]);
    $got = $f->verifier()->verify($token, ['invoices:read']);
    same('token-1', $got->claims['jti']);
    same(
        ['token-1', 'user-1', 'web-app', 'tenant-1', ['invoices:read', 'invoices:write'], ['invoices:read'], ['agent-1', 'agent-2'], [['type' => 'payment', 'amount' => 12.5]], START, START + 3600, ''],
        [$got->id, $got->subject, $got->clientId, $got->tenant, $got->scopes, $got->entitlements, $got->actors, $got->authorizationDetails, $got->issuedAt->getTimestamp(), $got->expiresAt->getTimestamp(), $got->keyThumbprint],
    );
    same([true, false], [$got->has('invoices:write'), $got->has('admin')]);
});

Tests::test('refused tokens', static function (): void {
    $f = new FakeIssuer();
    $now = $f->at;
    $at = ['typ' => 'at+jwt', 'kid' => 'one'];
    [$stranger, $edwards] = [newKey('one'), newKey('ed', 'EdDSA')];
    $f->keys[] = $edwards;
    $good = $f->token();
    $parts = explode('.', $good);
    $none = Encoding::toBase64Url('{"alg":"none","typ":"at+jwt","kid":"one"}');
    $v = $f->verifier();
    foreach ([
        'expired' => $f->token(['exp' => $now - 60]),
        'expired by the leeway' => $f->token(['exp' => $now - 30]),
        'without an end' => $f->token(['exp' => null]),
        'from another issuer' => $f->token(['iss' => 'https://other.example.com']),
        'without an issuer' => $f->token(['iss' => null]),
        'for another audience' => $f->token(['aud' => 'https://api.example.com']),
        'without an audience' => $f->token(['aud' => null]),
        'with an audience that is no text' => $f->token(['aud' => [API, 5]]),
        'issued in the future' => $f->token(['iat' => $now + 60]),
        'without the time of issue' => $f->token(['iat' => null]),
        'not valid yet' => $f->token(['nbf' => $now + 60]),
        'not valid yet, as text' => $f->token(['nbf' => '0']),
        'without a subject' => $f->token(['sub' => null]),
        'with a number as its subject' => $f->token(['sub' => 7]),
        'without a client' => $f->token(['client_id' => null]),
        'without an ID' => $f->token(['jti' => null]),
        'bound to a certificate' => $f->token(['cnf' => ['x5t#S256' => 'abc']]),
        'bound in two ways' => $f->token(['cnf' => ['jkt' => 'abc', 'x5t#S256' => 'abc']]),
        'bound to nothing' => $f->token(['cnf' => new stdClass()]),
        'bound to text' => $f->token(['cnf' => 'abc']),
        'with scopes as a list' => $f->token(['scope' => ['invoices:read']]),
        'with entitlements as text' => $f->token(['entitlements' => 'all']),
        'with an actor as text' => $f->token(['act' => 'agent-1']),
        'with details as text' => $f->token(['authorization_details' => ['payment']]),
        'with an end as text' => $f->token(['exp' => 'tomorrow']),
        'with an end far too large' => $f->token(['exp' => 1e300]),
        'an ID token' => $f->signed($f->key, ['typ' => 'JWT', 'kid' => 'one']),
        'without a type' => $f->signed($f->key, ['kid' => 'one']),
        'without the ID of the key' => $f->signed($f->key, ['typ' => 'at+jwt']),
        'with an unknown key' => $f->signed($stranger, ['kid' => 'two'] + $at),
        'signed by a stranger' => $f->signed($stranger, $at),
        'with an algorithm not listed' => $f->signed($edwards, ['kid' => 'ed'] + $at),
        'with a critical header' => $f->signed($f->key, $at + ['crit' => ['b64']]),
        'without a signature' => "{$parts[0]}.{$parts[1]}.",
        'with the algorithm none' => "{$none}.{$parts[1]}.",
        'with other claims' => "{$parts[0]}." . explode('.', $f->token(['scope' => 'admin']))[1] . ".{$parts[2]}",
        'with a line break at the end' => "{$good}\n",
        'not a JWT' => 'abc',
        'empty' => '',
        'three empty parts' => '..',
        'far too long' => $good . str_repeat('A', 20_000),
        'signed and too long' => $f->token(['more' => str_repeat('a', 16_000)]),
    ] as $name => $token) {
        same('invalid_token', codeOf(static fn () => $v->verify($token)), $name);
        $e = thrown(static fn () => $v->verify($token));
        same(false, strlen($token) > 5 && shows($e, $token), "{$name}, the token in the error");
    }
    $v->verify($good);
    same('insufficient_scope', codeOf(static fn () => $v->verify($good, ['invoices:read', 'admin'])));
    $v->verify($f->token(['exp' => $now - 20, 'iat' => $now + 20, 'nbf' => $now + 20]));
});

Tests::test('a key is used only for what it is published for', static function (): void {
    foreach ([['', []], ['', ['use' => 'sig', 'alg' => 'ES256']], ['invalid_token', ['use' => 'enc']], ['invalid_token', ['alg' => 'ES384']]] as [$want, $change]) {
        $f = new FakeIssuer();
        $http = static fn (AuthZero\Http\Request $r) => str_ends_with($r->address, '/keys') ? json(['keys' => [$f->key->jwk + ['kid' => 'one'] + $change]]) : $f->http($r);
        same($want, codeOf(static fn () => $f->verifier(http: $http)->verify($f->token())), json_encode($change));
    }
});

Tests::test('RS256 and nothing else', static function (): void {
    $f = new FakeIssuer();
    $key = newKey('rsa', 'RS256');
    $f->keys[] = $key;
    $token = $f->signed($key, ['typ' => 'application/at+jwt', 'kid' => 'rsa']);
    $f->verifier()->verify($token);
    same('invalid_token', codeOf(static fn () => $f->verifier(algorithms: [Algorithm::ES256])->verify($token)));
    fails(InvalidArgumentException::class, static fn () => $f->verifier(algorithms: ['none']));
    fails(InvalidArgumentException::class, static fn () => $f->verifier(algorithms: []));
});

Tests::test('keys are kept and loaded again', static function (): void {
    foreach (['a verifier that stays', 'a new verifier for each request'] as $kind) {
        $f = new FakeIssuer();
        $store = new MemoryStore($f->now(...));
        $v = $f->verifier(store: $store);
        $check = static function (string $token, string $want, int $loads) use ($f, &$v, $store, $kind): void {
            if ($kind === 'a new verifier for each request') {
                $v = $f->verifier(store: $store);
            }
            same($want, codeOf(static fn () => $v->verify($token)), $kind);
            same($loads, $f->hits['/keys'], "{$kind}, loads");
        };
        for ($i = 0; $i < 50; $i++) {
            $check($f->token(), '', 1);
        }
        $next = newKey('two');
        $rotated = static fn (string $kid = 'two'): string => $f->signed($next, ['typ' => 'at+jwt', 'kid' => $kid]);
        $check($rotated(), 'invalid_token', 1);
        $f->keys = [$next, $f->key];
        $f->at += 60;
        $check($rotated(), '', 2);
        for ($i = 0; $i < 3; $i++) {
            $check($rotated('three'), 'invalid_token', 2);
        }
        $f->keys = [$next];
        $f->at += 300;
        $check($f->token(), 'invalid_token', 3);
        $f->down = true;
        $f->at += 300;
        $check($rotated(), '', 4);
        $check($rotated(), '', 4);
        $f->at += 3600;
        same(true, str_starts_with(codeOf(static fn () => $v->verify($rotated())), 'another error'));
        $f->down = false;
        $f->at += 5;
        $check($rotated(), '', $f->hits['/keys'] + 1);
    }
});

Tests::test('a key set of another form is refused', static function (): void {
    foreach (['{"keys":["text"]}', '{"keys":{"a":{}}}', '{"keys":5}', '[]', '{}', '', json_encode(['keys' => array_fill(0, 101, ['kty' => 'EC'])])] as $body) {
        $f = new FakeIssuer();
        $http = static fn (AuthZero\Http\Request $r) => str_ends_with($r->address, '/keys') ? new AuthZero\Http\Response(200, [], $body) : $f->http($r);
        same(true, str_starts_with(codeOf(static fn () => $f->verifier(http: $http)->verify($f->token())), 'another error'), $body);
    }
});

Tests::test('the issuer has to be the right one', static function (): void {
    foreach ([['issuer' => 'https://other.example.com'], ['jwks_uri' => null], ['jwks_uri' => 'http://keys.example.com/'], ['jwks_uri' => 'http://localhost/']] as $change) {
        $f = new FakeIssuer();
        $f->metadata = [...$f->metadata, ...$change];
        same(true, str_starts_with(codeOf(static fn () => $f->verifier()->verify($f->token())), 'another error'), json_encode($change));
        if (isset($change['jwks_uri'])) {
            same('another error: jwks_uri of the issuer has to be an https address', codeOf(static fn () => $f->verifier()->verify($f->token())));
        }
    }
    foreach (['', 'north.example.com', 'http://north.example.com', ISSUER . '/', 'https://a:b@north.example.com', 'https://a@north.example.com', ISSUER . '?x=1', ISSUER . '?', ISSUER . '#a', 'https://north.example.com\\@evil.example', "https://north.example.com\n", 'http://127.0.0.1.example.com', 'ftp://north.example.com'] as $name) {
        fails(InvalidArgumentException::class, static fn () => new Verifier(issuer: $name, audience: API), $name);
    }
    foreach (['http://localhost:8080', 'http://127.0.0.1', 'http://[::1]:9', 'https://north.example.com/a'] as $name) {
        new Verifier(issuer: $name, audience: API);
    }
});

Tests::test('opaque tokens are introspected', static function (): void {
    $f = new FakeIssuer();
    $said = static fn (array $change = []): array => [...$f->claims($change), 'active' => true, 'token_type' => 'Bearer'];
    same('invalid_token', codeOf(static fn () => $f->verifier()->verify('opaque')));
    same('invalid_token', codeOf(static fn () => $f->verifier(clientId: 'a', clientSecret: 'b')->verify(str_repeat('a', (16 << 10) + 1))));
    same(false, isset($f->hits['/introspect']));
    $v = $f->verifier(clientId: 'my api', clientSecret: 'a:b c');
    $f->answer = $said();
    for ($i = 0; $i < 3; $i++) {
        same('user-1', $v->verify('opaque', ['invoices:read'])->subject);
    }
    same(1, $f->hits['/introspect']);
    same(['token' => 'opaque', 'token_type_hint' => 'access_token'], $f->form);
    same('my+api:a%3Ab+c', base64_decode(explode(' ', $f->sent->headers['authorization'])[1]));
    $f->answer = ['active' => false];
    $f->at += 10;
    for ($i = 0; $i < 2; $i++) {
        same('invalid_token', codeOf(static fn () => $v->verify('opaque')));
    }
    same(2, $f->hits['/introspect']);
    $f->answer = $said(['exp' => $f->at + 4]);
    $v->verify('short');
    $f->at += 4;
    same('invalid_token', codeOf(static fn () => $v->verify('short')));
    same(4, $f->hits['/introspect']);
    foreach ([['aud' => 'https://other.example.com'], ['aud' => null], ['iss' => 'https://other.example.com'], ['exp' => null], ['cnf' => ['x5t#S256' => 'a']]] as $change) {
        $f->answer = $said($change);
        same('invalid_token', codeOf(static fn () => $v->verify(json_encode($change))), json_encode($change));
    }
    foreach ([['active' => 'true'], []] as $answer) {
        $f->answer = $answer;
        same('another error: the token could not be introspected', codeOf(static fn () => $v->verify('strange')));
    }
    [$f->answer, $f->status] = [['error' => 'invalid_client'], 401];
    $e = fails(Problem::class, static fn () => $v->verify('failed'));
    same(['invalid_client', 401], [$e->problemCode, $e->status]);
    fails(InvalidArgumentException::class, static fn () => $f->verifier(clientSecret: 'x'));
});

Tests::test('proofs', static function (): void {
    $f = new FakeIssuer();
    [$device, $other] = [newKey(), newKey()];
    $token = $f->token(['cnf' => ['jkt' => PublicKey::read($device->jwk)->thumbprint]]);
    $plain = $f->token();
    $v = $f->verifier();
    $check = static function (string $scheme, string $sent, string ...$proofs) use (&$v): string {
        return codeOf(static fn () => $v->verifyRequest('GET', '/v1/invoices?page=2', ['Authorization' => ["{$scheme} {$sent}"], 'DPoP' => $proofs]));
    };
    $prove = static fn (mixed ...$change): string => $f->proof(...[...['key' => $device, 'token' => $token], ...$change]);
    $forged = $prove(key: $other, header: ['jwk' => $device->jwk]);
    $bad = 'invalid_dpop_proof';
    foreach ([
        ['good', '', 'DPoP', $token, $prove()],
        ['small letters', '', 'dpop', $token, $prove()],
        ['another writing of the host', '', 'DPoP', $token, $prove(address: 'HTTPS://API.example.com:443/v1/invoices?a=b')],
        ['no proof', $bad, 'DPoP', $token],
        ['two proofs', $bad, 'DPoP', $token, $prove(), $prove()],
        ['two proofs in one header', $bad, 'DPoP', $token, $prove() . ', ' . $prove()],
        ['as a Bearer token', 'invalid_token', 'Bearer', $token, $prove()],
        ['an unbound token as DPoP', 'invalid_token', 'DPoP', $plain, $prove()],
        ['another key', $bad, 'DPoP', $token, $prove(key: $other)],
        ['another method', $bad, 'DPoP', $token, $prove(method: 'POST')],
        ['another path', $bad, 'DPoP', $token, $prove(address: 'https://api.example.com/v1/users')],
        ['another writing of the path', $bad, 'DPoP', $token, $prove(address: 'https://api.example.com/v1/a/../invoices')],
        ['another host', $bad, 'DPoP', $token, $prove(address: 'https://10.0.0.1/v1/invoices')],
        ['another scheme', $bad, 'DPoP', $token, $prove(address: 'http://api.example.com/v1/invoices')],
        ['a user in the address', $bad, 'DPoP', $token, $prove(address: 'https://a@api.example.com/v1/invoices')],
        ['another token', $bad, 'DPoP', $token, $prove(token: 'other')],
        ['no token', $bad, 'DPoP', $token, $prove(token: '')],
        ['too old', $bad, 'DPoP', $token, $prove(at: $f->at - 61)],
        ['too new', $bad, 'DPoP', $token, $prove(at: $f->at + 61)],
        ['no ID', $bad, 'DPoP', $token, $prove(claims: ['jti' => ''])],
        ['a long ID', $bad, 'DPoP', $token, $prove(claims: ['jti' => str_repeat('a', 201)])],
        ['another type', $bad, 'DPoP', $token, $prove(header: ['typ' => 'JWT'])],
        ['a private key', $bad, 'DPoP', $token, $prove(header: ['jwk' => $device->jwk + ['d' => 'AAAA']])],
        ['no key', $bad, 'DPoP', $token, $prove(header: ['jwk' => null])],
        ['a public key that did not sign', $bad, 'DPoP', $token, $forged],
        ['far too long', $bad, 'DPoP', $token, $prove(claims: ['more' => str_repeat('a', 16_000)])],
        ['the token as its own proof', $bad, 'DPoP', $token, $token],
        ['two tokens in one header', 'invalid_token', 'Bearer', "{$plain}, Bearer x"],
        ['a user name and password', 'invalid_token', 'Basic', 'YTpi'],
        ['an unbound token as a bearer', '', 'Bearer', $plain],
    ] as $case) {
        [$name, $want, $scheme, $sent] = $case;
        same($want, $check($scheme, $sent, ...array_slice($case, 4)), $name);
    }
    $once = $prove();
    same('', $check('DPoP', $token, $once));
    same($bad, $check('DPoP', $token, $once));
    same($bad, codeOf(static fn () => $v->verify($token)));
    same('invalid_token', codeOf(static fn () => $v->verifyRequest('GET', '/v1/invoices', ['authorization' => ["Bearer {$plain}", "Bearer {$plain}"]])));
    $v = $f->verifier(requireDPoP: true);
    same('invalid_token', $check('Bearer', $plain));
    same('', $check('DPoP', $token, $prove()));
});

Tests::test('a proof works once for all verifiers with one store', static function (): void {
    foreach ([-60, 0, 60] as $offset) {
        $f = new FakeIssuer();
        $device = newKey();
        $token = $f->token(['cnf' => ['jkt' => PublicKey::read($device->jwk)->thumbprint]]);
        $store = new MemoryStore($f->now(...));
        $headers = ['authorization' => "DPoP {$token}", 'dpop' => $f->proof($device, $token, at: $f->at + $offset)];
        $send = static fn (): string => codeOf(static fn () => $f->verifier(store: $store)->verifyRequest('GET', '/v1/invoices', $headers));
        same('', $send());
        same('invalid_dpop_proof', $send());
        for ($left = 60 - $offset; $left >= 0; $left -= 20) {
            $f->at += 20;
            same('invalid_dpop_proof', $send(), "{$offset}, {$left} seconds left");
        }
    }
});

Tests::test('a verifier without a lasting store refuses to forget', static function (): void {
    foreach (['fpm-fcgi', 'apache2handler', 'cgi-fcgi', 'cli-server', 'frankenphp'] as $sapi) {
        fails(LogicException::class, static fn () => Keep::seen(null, time(...), $sapi), $sapi, 'give a store');
        $store = new MemoryStore();
        same($store, Keep::seen($store, time(...), $sapi));
    }
    same(true, Keep::seen(null, time(...)) instanceof MemoryStore);
});

Tests::test('entries that are lost or changed never help', static function (): void {
    $f = new FakeIssuer();
    $store = new class ($f->now(...)) implements AuthZero\Store {
        public array $all = [];
        public bool $full = false;

        public function __construct(private Closure $now)
        {
        }

        public function get(string $key): ?string
        {
            return $this->all[$key] ?? null;
        }

        public function set(string $key, string $value, int $seconds): void
        {
            $this->all[$key] = $value;
        }

        public function add(string $key, int $seconds): bool
        {
            return !$this->full;
        }

        public function remove(string $key): void
        {
            unset($this->all[$key]);
        }
    };
    $v = $f->verifier(store: $store, clientId: 'api', clientSecret: 'pa55word');
    $f->answer = ['active' => false];
    same('invalid_token', codeOf(static fn () => $v->verify('opaque')));
    [$name] = array_values(array_filter(array_keys($store->all), static fn (string $k): bool => str_contains($k, ':answer:')));
    $f->answer = [...$f->claims(), 'active' => true];
    $v->verify('another');
    [, $other] = array_values(array_filter(array_keys($store->all), static fn (string $k): bool => str_contains($k, ':answer:')));
    $f->answer = ['active' => false];
    foreach (['moved' => $store->all[$other], 'made up' => json_encode(['said' => [...$f->claims(), 'active' => true], 'until' => $f->at + 9]), 'broken' => 'AAAA', 'empty' => ''] as $kind => $value) {
        $store->all[$name] = $value;
        $asked = $f->hits['/introspect'];
        same('invalid_token', codeOf(static fn () => $v->verify('opaque')), $kind);
        same($asked + 1, $f->hits['/introspect'], $kind);
    }
    same(false, str_contains(json_encode($store->all), 'user-1'));
    $f->at += 10;
    $asked = $f->hits['/introspect'];
    same('invalid_token', codeOf(static fn () => $v->verify('another')));
    same($asked + 1, $f->hits['/introspect'], 'an answer that the store keeps too long');
    $good = $f->token();
    $v->verify($good);
    $f->down = true;
    $f->at += 3601;
    same(true, str_starts_with(codeOf(static fn () => $f->verifier(store: $store)->verify($f->token())), 'another error'), 'keys that the store keeps too long');
    $f->at -= 3601;
    $store->all = [];
    same(true, str_starts_with(codeOf(static fn () => $f->verifier(store: $store)->verify($good)), 'another error'));
    $f->down = false;
    $f->at += 60;
    $f->answer = ['access_token' => 'first', 'token_type' => 'Bearer', 'expires_in' => 60];
    $service = static fn (): string => (new AuthZero\Service(issuer: ISSUER, clientId: 'a', clientSecret: 'b', store: $store, http: $f->http(...), now: $f->now(...)))->token()->value();
    same('first', $service());
    $f->answer['access_token'] = 'second';
    $f->at += 48;
    same('second', $service(), 'a token that the store keeps too long');
    $store->full = true;
    $device = newKey();
    $token = $f->token(['cnf' => ['jkt' => PublicKey::read($device->jwk)->thumbprint]]);
    same('invalid_dpop_proof', codeOf(static fn () => $v->verifyRequest('GET', '/v1/invoices', ['authorization' => "DPoP {$token}", 'dpop' => $f->proof($device, $token)])));
});

Tests::test('answers to requests', static function (): void {
    $f = new FakeIssuer();
    $v = $f->verifier(scopes: ['invoices:read']);
    $metadata = 'resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/v1"';
    $algorithms = array_column(Algorithm::known(), 'value');
    $algs = 'algs="' . implode(' ', $algorithms) . '"';
    foreach ([
        ['a good token', "Bearer {$f->token()}", 200, null, 'user-1'],
        ['no token', null, 401, "Bearer scope=\"invoices:read\", {$metadata}", '{"error":"missing_token"}'],
        ['a bad token', 'Bearer abc', 401, "Bearer error=\"invalid_token\", scope=\"invoices:read\", {$metadata}", '{"error":"invalid_token"}'],
        ['too few scopes', "Bearer {$f->token(['scope' => 'openid'])}", 403, "Bearer error=\"insufficient_scope\", scope=\"invoices:read\", {$metadata}", '{"error":"insufficient_scope"}'],
        ['no proof', "DPoP {$f->token(['cnf' => ['jkt' => 'a']])}", 401, "DPoP {$algs}, error=\"invalid_dpop_proof\", scope=\"invoices:read\", {$metadata}", '{"error":"invalid_dpop_proof"}'],
        ['a bad token as DPoP', 'dpop abc', 401, "DPoP {$algs}, error=\"invalid_token\", scope=\"invoices:read\", {$metadata}", '{"error":"invalid_token"}'],
    ] as [$name, $authorization, $status, $challenge, $body]) {
        $headers = Headers::fromServer($authorization === null ? [] : ['HTTP_AUTHORIZATION' => $authorization]);
        try {
            $got = [200, null, $v->verifyRequest('GET', '/v1/invoices', $headers, ['invoices:read'])->subject];
        } catch (Throwable $e) {
            $a = $v->refusal($e, ['invoices:read'], $headers);
            $got = [$a->status, $a->headers['www-authenticate'], $a->body];
        }
        same([$status, $challenge, $body], $got, $name);
    }
    same('/.well-known/oauth-protected-resource/v1', $v->metadataPath);
    same([
        'resource' => API,
        'authorization_servers' => [ISSUER],
        'scopes_supported' => ['invoices:read'],
        'bearer_methods_supported' => ['header'],
        'dpop_signing_alg_values_supported' => $algorithms,
    ], json_decode($v->serveMetadata()->body, true));
    same([405, 'GET, HEAD'], [$v->serveMetadata('POST')->status, $v->serveMetadata('POST')->headers['allow']]);
    same([200, ''], [$v->serveMetadata('HEAD')->status, $v->serveMetadata('HEAD')->body]);
    same(true, $f->verifier(requireDPoP: true)->metadata()['dpop_bound_access_tokens_required']);
    $f->down = true;
    $down = $v = $f->verifier();
    $a = $down->refusal(thrown(static fn () => $v->verify($f->token())));
    same([503, false], [$a->status, isset($a->headers['www-authenticate'])]);
});

Tests::test('the headers of $_SERVER', static function (): void {
    same(['authorization' => 'Bearer a', 'dpop' => 'b', 'webhook-id' => 'c'], Headers::fromServer(['HTTP_AUTHORIZATION' => 'Bearer a', 'HTTP_DPOP' => 'b', 'HTTP_WEBHOOK_ID' => 'c', 'REQUEST_METHOD' => 'GET', 'REDIRECT_HTTP_AUTHORIZATION' => 'Bearer x']));
    same(['authorization' => 'Bearer a'], Headers::fromServer(['REDIRECT_HTTP_AUTHORIZATION' => 'Bearer a']));
});
