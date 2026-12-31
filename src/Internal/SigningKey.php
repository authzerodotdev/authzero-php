<?php

declare(strict_types=1);

namespace AuthZero\Internal;

use AuthZero\Algorithm;

final readonly class SigningKey
{
    private const EDWARDS = "\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20";
    private const CURVES = ['prime256v1' => ['P-256', Algorithm::ES256], 'secp384r1' => ['P-384', Algorithm::ES384]];
    private const RSA = ['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi'];

    private function __construct(
        public Algorithm $algorithm,
        private \OpenSSLAsymmetricKey|\SensitiveParameterValue $key,
        public array $jwk,
        public ?string $id = null,
    ) {
    }

    public static function fresh(): self
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        return ($key === false ? null : self::from($key)) ?? throw new \RuntimeException('a new key could not be made');
    }

    public static function read(#[\SensitiveParameter] string|array $given): self
    {
        $jwk = is_array($given) ? $given : Encoding::object($given);
        $key = $jwk !== null ? self::fromJwk($jwk) : self::fromPem($given);
        return $key ?? throw new \InvalidArgumentException(
            'the private key has to be PKCS #8 PEM or a JWK with an EC P-256 or P-384, Ed25519 or RSA key of at least 2048 bits',
        );
    }

    public function export(): string
    {
        if ($this->key instanceof \SensitiveParameterValue || !openssl_pkey_export($this->key, $pem)) {
            throw new \RuntimeException('the key could not be written');
        }
        return $pem;
    }

    public function sign(array $header, #[\SensitiveParameter] array $claims): string
    {
        $part = static fn (array $v): string => Encoding::toBase64Url(Encoding::json((object) $v));
        $message = $part([...array_filter($header, static fn (mixed $v): bool => $v !== null), 'alg' => $this->algorithm->value]) . '.' . $part($claims);
        return $message . '.' . Encoding::toBase64Url($this->signature($message));
    }

    public function proof(string $method, string $address, #[\SensitiveParameter] ?string $token, int|float $now): string
    {
        $to = Address::read($address) ?? throw new \InvalidArgumentException('the address of a request has to be complete and encoded');
        $claims = ['htm' => $method, 'htu' => $to->target(), 'jti' => Encoding::toBase64Url(random_bytes(24)), 'iat' => (int) floor($now)];
        if ($token !== null) {
            $claims['ath'] = Encoding::hash($token);
        }
        return $this->sign(['typ' => 'dpop+jwt', 'jwk' => $this->jwk], $claims);
    }

    private function signature(string $message): string
    {
        if ($this->key instanceof \SensitiveParameterValue) {
            return sodium_crypto_sign_detached($message, $this->key->getValue());
        }
        if (!openssl_sign($message, $signature, $this->key, $this->algorithm === Algorithm::ES384 ? 'sha384' : 'sha256')) {
            throw new \RuntimeException('the key could not sign');
        }
        return isset($this->jwk['crv']) ? Der::toRaw($signature, PublicKey::SIZES[$this->jwk['crv']]) : $signature;
    }

    private static function fromPem(#[\SensitiveParameter] string $given): ?self
    {
        if (preg_match('~-----BEGIN PRIVATE KEY-----([\sA-Za-z0-9+/=]+)-----END PRIVATE KEY-----~', $given, $m) !== 1) {
            return null;
        }
        $der = Encoding::fromBase64(preg_replace('/\s/', '', $m[1]));
        if ($der === null) {
            return null;
        }
        if (strlen($der) === strlen(self::EDWARDS) + SODIUM_CRYPTO_SIGN_SEEDBYTES && str_starts_with($der, self::EDWARDS)) {
            return self::edwards(substr($der, strlen(self::EDWARDS)));
        }
        $key = openssl_pkey_get_private(Der::pem('PRIVATE KEY', $der));
        return $key === false ? null : self::from($key);
    }

    private static function fromJwk(#[\SensitiveParameter] array $jwk): ?self
    {
        $public = PublicKey::read($jwk);
        $d = Encoding::fromBase64Url($jwk['d'] ?? null);
        if ($public === null || $d === null || $d === '') {
            return null;
        }
        $id = is_string($jwk['kid'] ?? null) && $jwk['kid'] !== '' ? $jwk['kid'] : null;
        $key = match ($jwk['kty']) {
            'EC' => strlen($d) === PublicKey::SIZES[$jwk['crv']] ? self::fromDer(Der::ecPrivate($jwk['crv'], $d), $id) : null,
            'OKP' => strlen($d) === SODIUM_CRYPTO_SIGN_SEEDBYTES ? self::edwards($d, $id) : null,
            'RSA' => self::rsa($jwk, $id),
        };
        if ($key === null || !hash_equals($public->thumbprint, PublicKey::read($key->jwk)?->thumbprint ?? '')) {
            return null;
        }
        return Jwt::parse($key->sign([], []))?->signedBy($public) ? $key : null;
    }

    private static function rsa(#[\SensitiveParameter] array $jwk, ?string $id): ?self
    {
        $numbers = array_map(static fn (string $name): ?string => Encoding::fromBase64Url($jwk[$name] ?? null), self::RSA);
        return in_array(null, $numbers, true) || in_array('', $numbers, true) ? null : self::fromDer(Der::rsaPrivate(...$numbers), $id);
    }

    private static function fromDer(#[\SensitiveParameter] string $pem, ?string $id): ?self
    {
        $key = openssl_pkey_get_private($pem);
        return $key === false ? null : self::from($key, $id);
    }

    private static function edwards(#[\SensitiveParameter] string $seed, ?string $id = null): self
    {
        $pair = sodium_crypto_sign_seed_keypair($seed);
        $jwk = ['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => Encoding::toBase64Url(sodium_crypto_sign_publickey($pair))];
        return new self(Algorithm::EdDSA, new \SensitiveParameterValue(sodium_crypto_sign_secretkey($pair)), $jwk, $id);
    }

    private static function from(\OpenSSLAsymmetricKey $key, ?string $id = null): ?self
    {
        $details = openssl_pkey_get_details($key) ?: [];
        if (($details['type'] ?? null) === OPENSSL_KEYTYPE_EC) {
            [$curve, $algorithm] = self::CURVES[$details['ec']['curve_name'] ?? ''] ?? [null, null];
            if ($curve === null) {
                return null;
            }
            $part = static fn (string $n): string => Encoding::toBase64Url(str_pad($n, PublicKey::SIZES[$curve], "\x00", STR_PAD_LEFT));
            return new self($algorithm, $key, ['kty' => 'EC', 'crv' => $curve, 'x' => $part($details['ec']['x']), 'y' => $part($details['ec']['y'])], $id);
        }
        if (($details['type'] ?? null) === OPENSSL_KEYTYPE_RSA && $details['bits'] >= 8 * PublicKey::MIN_RSA_BYTES) {
            $jwk = ['kty' => 'RSA', 'n' => Encoding::toBase64Url($details['rsa']['n']), 'e' => Encoding::toBase64Url($details['rsa']['e'])];
            return new self(Algorithm::RS256, $key, $jwk, $id);
        }
        return null;
    }
}
