<?php

declare(strict_types=1);

use AuthZero\Algorithm;
use AuthZero\Internal\Der;
use AuthZero\Internal\Encoding;
use AuthZero\Internal\Jwt;
use AuthZero\Internal\PublicKey;
use AuthZero\Internal\SigningKey;

$ec = static fn (string $curve): array => ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve];

Tests::test('private keys', static function () use ($ec): void {
    $seed = Der::pem('PRIVATE KEY', "\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20" . random_bytes(32));
    foreach ([
        ['ES256', newPem($ec('prime256v1'))],
        ['ES384', newPem($ec('secp384r1'))],
        ['RS256', newPem(['private_key_bits' => 2048])],
        ['EdDSA', $seed],
        ['RS256', newJwk('RS256')],
        ['ES384', json_encode(newJwk('ES384'))],
        ['ES256', newJwk('ES256')],
        ['EdDSA', newJwk('EdDSA')],
    ] as [$want, $given]) {
        $key = SigningKey::read($given);
        same($want, $key->algorithm->value);
        same(true, Jwt::parse($key->sign([], []))->signedBy(PublicKey::read($key->jwk)), $want);
    }
    $open = array_diff_key(newJwk('ES256'), ['d' => '']);
    $file = tempnam(sys_get_temp_dir(), 'authzero-php-');
    file_put_contents($file, newPem($ec('prime256v1')));
    foreach ([
        'nothing' => '',
        'an empty object' => '{}',
        'a public key' => $open,
        'a short RSA key' => newPem(['private_key_bits' => 1024]),
        'another curve' => newPem($ec('secp521r1')),
        'the parts of two keys' => ['d' => newJwk('ES256')['d']] + newJwk('ES256'),
        'the parts of two RSA keys' => array_diff_key(newJwk('RS256'), ['n' => '']) + newJwk('RS256'),
        'the path of a file' => "file://{$file}",
    ] as $name => $given) {
        $e = fails(InvalidArgumentException::class, static fn () => SigningKey::read($given), $name);
        if (is_string($given) && strlen($given) > 100) {
            same(false, shows($e, substr($given, 30, 40)), "{$name} in the trace");
        }
    }
    unlink($file);
});

Tests::test('signatures of elliptic curves have one form', static function (): void {
    foreach (['ES256' => 32, 'ES384' => 48] as $kind => $size) {
        $key = newKey('one', $kind);
        $public = PublicKey::read($key->jwk);
        $a = Algorithm::from($kind);
        for ($i = 0; $i < 600; $i++) {
            $parts = explode('.', $key->sign([], ['n' => $i]));
            $raw = Encoding::fromBase64Url($parts[2]);
            same(2 * $size, strlen($raw));
            same(true, $public->verifies($a, "{$parts[0]}.{$parts[1]}", $raw));
        }
        $message = "{$parts[0]}.{$parts[1]}";
        $half = str_split($raw, $size);
        foreach ([
            'nothing' => '',
            'only zeros' => str_repeat("\x00", 2 * $size),
            'one byte more' => "{$raw}\x00",
            'one byte less' => substr($raw, 1),
            'zeros in front' => "\x00{$half[0]}\x00{$half[1]}",
            'as DER' => Der::fromRaw($raw),
            'the halves swapped' => $half[1] . $half[0],
        ] as $name => $bad) {
            same(false, $public->verifies($a, $message, $bad), $name);
        }
    }
});

Tests::test('public keys with short coordinates', static function (): void {
    $short = 0;
    for ($i = 0; $i < 1500 && $short < 3; $i++) {
        $key = SigningKey::fresh();
        if (min(ord(Encoding::fromBase64Url($key->jwk['x'])[0]), ord(Encoding::fromBase64Url($key->jwk['y'])[0])) === 0) {
            $short++;
            same(true, Jwt::parse($key->sign([], []))->signedBy(PublicKey::read($key->jwk)));
        }
    }
    same(3, $short);
});

Tests::test('keys that do not fit', static function (): void {
    $point = newJwk('ES256');
    $rsa = newJwk('RS256');
    $n = Encoding::fromBase64Url($rsa['n']);
    $both = Encoding::fromBase64Url($point['x']) . Encoding::fromBase64Url($point['y']);
    foreach ([
        'no point of the curve' => ['y' => $point['x']] + $point,
        'a short coordinate' => ['x' => Encoding::toBase64Url(substr(Encoding::fromBase64Url($point['x']), 1))] + $point,
        'coordinates cut in another place' => ['x' => Encoding::toBase64Url(substr($both, 0, 33)), 'y' => Encoding::toBase64Url(substr($both, 33))] + $point,
        'another curve' => ['crv' => 'P-384'] + $point,
        'an unknown curve' => ['crv' => 'secp256k1'] + $point,
        'a coordinate with padding' => ['x' => "{$point['x']}="] + $point,
        'a coordinate that is no text' => ['x' => 5] + $point,
        'a modulus of 1024 bits' => ['n' => Encoding::toBase64Url(substr($n, 0, 128))] + $rsa,
        'a modulus with a zero in front' => ['n' => Encoding::toBase64Url("\x00{$n}")] + $rsa,
        'the exponent 1' => ['e' => 'AQ'] + $rsa,
        'an even exponent' => ['e' => 'BA'] + $rsa,
        'a huge exponent' => ['e' => 'AQAAAAE'] + $rsa,
        'a shared secret' => ['kty' => 'oct', 'k' => 'AAAA'],
        'a short Ed25519 key' => ['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => 'AAAA'],
        'nothing' => [],
        'no object' => 'text',
    ] as $name => $jwk) {
        same(null, PublicKey::read($jwk), $name);
    }
    same(true, PublicKey::read($rsa)->thumbprint !== '');
});

Tests::test('the thumbprint of RFC 7638', static function (): void {
    $n = '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw';
    same('NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs', PublicKey::read(['kty' => 'RSA', 'n' => $n, 'e' => 'AQAB', 'alg' => 'RS256'])->thumbprint);
});

Tests::test('RSA with PSS has a salt of 32 bytes', static function (): void {
    if (!Algorithm::PS256->available()) {
        same(false, in_array(Algorithm::PS256, Algorithm::known(), true));
        return;
    }
    $key = openssl_pkey_new(['private_key_bits' => 2048]);
    $rsa = openssl_pkey_get_details($key)['rsa'];
    $public = PublicKey::read(['kty' => 'RSA', 'n' => Encoding::toBase64Url($rsa['n']), 'e' => Encoding::toBase64Url($rsa['e'])]);
    foreach ([[32, true], [20, false], [64, false]] as [$salt, $want]) {
        openssl_sign('text', $signature, $key, 'sha256', OPENSSL_PKCS1_PSS_PADDING, $salt);
        same($want, $public->verifies(Algorithm::PS256, 'text', $signature), "{$salt} bytes");
        same(false, $public->verifies(Algorithm::RS256, 'text', $signature));
    }
});

Tests::test('base64 has one form', static function (): void {
    foreach (['YQ' => 'a', '' => '', 'YWI' => 'ab', '-_8' => "\xfb\xff"] as $s => $want) {
        same($want, Encoding::fromBase64Url((string) $s));
    }
    foreach (['YR', 'YQ==', 'Y', "YQ\n", 'YQ ', '+/8', 'Y Q', null, 5] as $s) {
        same(null, Encoding::fromBase64Url($s), json_encode($s));
    }
    foreach (['YR==', 'YQ', "YQ==\n", '-_8='] as $s) {
        same(null, Encoding::fromBase64($s), $s);
    }
});
