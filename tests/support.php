<?php

declare(strict_types=1);

require __DIR__ . '/../autoload.php';

use AuthZero\Http\Request;
use AuthZero\Http\Response;
use AuthZero\Internal\Encoding;
use AuthZero\Internal\SigningKey;
use AuthZero\Problem;
use AuthZero\Refusal;
use AuthZero\Verifier;

error_reporting(E_ALL);
ini_set('zend.exception_ignore_args', '0');
set_error_handler(static function (int $level, string $message, string $file, int $line): never {
    throw new ErrorException($message, 0, $level, $file, $line);
});

const API = 'https://api.example.com/v1';
const ISSUER = 'https://north.example.com';
const START = 1_800_000_000;

final class Tests
{
    private static int $failed = 0;

    public static function test(string $name, callable $run): void
    {
        try {
            $run();
            echo "ok      {$name}\n";
        } catch (Throwable $e) {
            self::$failed++;
            echo "FAILED  {$name}: ", $e::class, ': ', $e->getMessage(), ' (', basename($e->getFile()), ':', $e->getLine(), ")\n";
        }
    }

    public static function end(): never
    {
        echo self::$failed === 0 ? "all tests passed\n" : self::$failed . " failed\n";
        exit(self::$failed === 0 ? 0 : 1);
    }
}

function same(mixed $want, mixed $got, string $name = ''): void
{
    if ($want !== $got) {
        $show = static fn (mixed $v): string => json_encode($v, JSON_PARTIAL_OUTPUT_ON_ERROR | JSON_UNESCAPED_SLASHES) ?: '?';
        throw new AssertionError(trim("{$name}: ") . ' want ' . $show($want) . ', got ' . $show($got));
    }
}

function thrown(callable $run): ?Throwable
{
    try {
        $run();
        return null;
    } catch (Throwable $e) {
        return $e;
    }
}

function fails(string $class, callable $run, string $name = '', string $says = ''): Throwable
{
    $e = thrown($run);
    if (!$e instanceof $class || !str_contains($e->getMessage(), $says)) {
        throw new AssertionError("{$name}: want {$class} {$says}, got " . ($e === null ? 'nothing' : $e::class . ': ' . $e->getMessage()));
    }
    return $e;
}

function codeOf(callable $run): string
{
    $e = thrown($run);
    return match (true) {
        $e === null => '',
        $e instanceof Refusal => $e->refusalCode->value,
        $e instanceof Problem => $e->problemCode,
        default => 'another error: ' . $e->getMessage(),
    };
}

function shows(Throwable $e, string $secret): bool
{
    $frames = array_filter($e->getTrace(), static fn (array $f): bool => str_starts_with($f['class'] ?? '', 'AuthZero\\'));
    return str_contains($e->getMessage() . print_r(array_column($frames, 'args'), true), $secret);
}

function json(array $value, int $status = 200, array $headers = []): Response
{
    return new Response($status, $headers, json_encode((object) $value));
}

function newKey(?string $id = null, string $kind = 'ES256'): SigningKey
{
    return SigningKey::read(newJwk($kind) + ['kid' => $id ?? '']);
}

function newPem(array $options): string
{
    openssl_pkey_export(openssl_pkey_new($options), $pem);
    return $pem;
}

function newJwk(string $kind): array
{
    $encode = Encoding::toBase64Url(...);
    if ($kind === 'EdDSA') {
        $pair = sodium_crypto_sign_keypair();
        $seed = substr(sodium_crypto_sign_secretkey($pair), 0, 32);
        return ['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => $encode(sodium_crypto_sign_publickey($pair)), 'd' => $encode($seed)];
    }
    if ($kind === 'RS256') {
        $rsa = openssl_pkey_get_details(openssl_pkey_new(['private_key_bits' => 2048]))['rsa'];
        $names = ['n' => 'n', 'e' => 'e', 'd' => 'd', 'p' => 'p', 'q' => 'q', 'dp' => 'dmp1', 'dq' => 'dmq1', 'qi' => 'iqmp'];
        return ['kty' => 'RSA'] + array_map(static fn (string $n): string => $encode($rsa[$n]), $names);
    }
    [$curve, $crv, $size] = $kind === 'ES384' ? ['secp384r1', 'P-384', 48] : ['prime256v1', 'P-256', 32];
    $ec = openssl_pkey_get_details(openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve]))['ec'];
    $part = static fn (string $n): string => $encode(str_pad($n, $size, "\x00", STR_PAD_LEFT));
    return ['kty' => 'EC', 'crv' => $crv, 'x' => $part($ec['x']), 'y' => $part($ec['y']), 'd' => $part($ec['d'])];
}

final class FakeIssuer
{
    public static ?self $current = null;
    public SigningKey $key;
    public array $keys;
    public int|float $at = START;
    public array $hits = [];
    public bool $down = false;
    public int $status = 200;
    public array $answer = [];
    public array $metadata = [
        'issuer' => ISSUER,
        'jwks_uri' => ISSUER . '/keys',
        'token_endpoint' => ISSUER . '/token',
        'introspection_endpoint' => ISSUER . '/introspect',
    ];
    public ?Request $sent = null;
    public array $form = [];
    public ?Closure $respond = null;

    public function __construct()
    {
        $this->key = newKey('one');
        $this->keys = [$this->key];
    }

    public function now(): int|float
    {
        return $this->at;
    }

    public function http(Request $request): Response
    {
        $path = parse_url($request->address, PHP_URL_PATH);
        $this->hits[$path] = ($this->hits[$path] ?? 0) + 1;
        if ($this->down) {
            return new Response(502);
        }
        if ($path === '/.well-known/oauth-authorization-server') {
            return json($this->metadata);
        }
        if ($path === '/keys') {
            return json(['keys' => array_map(static fn (SigningKey $k): array => $k->jwk + ['kid' => $k->id, 'use' => 'sig', 'alg' => $k->algorithm->value], $this->keys)]);
        }
        $this->sent = $request;
        parse_str($request->body ?? '', $this->form);
        return $this->respond ? ($this->respond)($path, $request) : json($this->answer, $this->status);
    }

    public function claims(array $change = []): array
    {
        return array_filter([
            ...[
                'iss' => ISSUER,
                'sub' => 'user-1',
                'aud' => API,
                'client_id' => 'web-app',
                'scope' => 'invoices:read invoices:write',
                'jti' => 'token-1',
                'iat' => $this->at,
                'exp' => $this->at + 3600,
            ],
            ...$change,
        ], static fn (mixed $v): bool => $v !== null);
    }

    public function signed(SigningKey $key, array $header, array $change = []): string
    {
        return $key->sign($header, $this->claims($change));
    }

    public function token(array $change = []): string
    {
        return $this->signed($this->key, ['typ' => 'at+jwt', 'kid' => 'one'], $change);
    }

    public function verifier(mixed ...$change): Verifier
    {
        return new Verifier(...[...['issuer' => ISSUER, 'audience' => API, 'http' => $this->http(...), 'now' => $this->now(...)], ...$change]);
    }

    public function proof(SigningKey $key, string $token, string $method = 'GET', string $address = API . '/invoices', ?int $at = null, array $header = [], array $claims = []): string
    {
        $c = ['htm' => $method, 'htu' => $address, 'jti' => bin2hex(random_bytes(16)), 'iat' => $at ?? $this->at];
        return $key->sign(['typ' => 'dpop+jwt', 'jwk' => $key->jwk, ...$header], [...$c, ...($token === '' ? [] : ['ath' => Encoding::hash($token)]), ...$claims]);
    }
}
