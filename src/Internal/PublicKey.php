<?php

declare(strict_types=1);

namespace AuthZero\Internal;

use AuthZero\Algorithm;

final readonly class PublicKey
{
    public const SIZES = ['P-256' => 32, 'P-384' => 48];
    public const MIN_RSA_BYTES = 256;

    private function __construct(
        private string $kind,
        private \OpenSSLAsymmetricKey|string $key,
        public string $thumbprint,
    ) {
    }

    public static function read(mixed $jwk): ?self
    {
        if (!is_array($jwk)) {
            return null;
        }
        return match ($jwk['kty'] ?? null) {
            'EC' => self::ec($jwk),
            'RSA' => self::rsa($jwk),
            'OKP' => self::edwards($jwk),
            default => null,
        };
    }

    public function verifies(Algorithm $algorithm, string $message, string $signature): bool
    {
        return match ([$algorithm, $this->kind]) {
            [Algorithm::ES256, 'P-256'] => $this->ecdsa($message, $signature, 'sha256'),
            [Algorithm::ES384, 'P-384'] => $this->ecdsa($message, $signature, 'sha384'),
            [Algorithm::RS256, 'RSA'] => openssl_verify($message, $signature, $this->key, 'sha256') === 1,
            [Algorithm::PS256, 'RSA'] => $algorithm->available() && openssl_verify($message, $signature, $this->key, 'sha256', OPENSSL_PKCS1_PSS_PADDING, 32) === 1,
            [Algorithm::EdDSA, 'Ed25519'] => strlen($signature) === SODIUM_CRYPTO_SIGN_BYTES && sodium_crypto_sign_verify_detached($signature, $message, $this->key),
            default => false,
        };
    }

    private function ecdsa(string $message, string $signature, string $digest): bool
    {
        return strlen($signature) === 2 * self::SIZES[$this->kind] && openssl_verify($message, Der::fromRaw($signature), $this->key, $digest) === 1;
    }

    private static function ec(array $jwk): ?self
    {
        $curve = $jwk['crv'] ?? null;
        $size = is_string($curve) ? self::SIZES[$curve] ?? null : null;
        [$x, $y] = [Encoding::fromBase64Url($jwk['x'] ?? null), Encoding::fromBase64Url($jwk['y'] ?? null)];
        if ($size === null || $x === null || $y === null || strlen($x) !== $size || strlen($y) !== $size) {
            return null;
        }
        return self::from($curve, Der::ecPublic($curve, $x, $y), ['crv' => $curve, 'kty' => 'EC', 'x' => $jwk['x'], 'y' => $jwk['y']]);
    }

    private static function rsa(array $jwk): ?self
    {
        [$n, $e] = [Encoding::fromBase64Url($jwk['n'] ?? null), Encoding::fromBase64Url($jwk['e'] ?? null)];
        if ($n === null || strlen($n) < self::MIN_RSA_BYTES || ord($n[0]) < 0x80 || $e === null || $e === '' || strlen($e) > 4) {
            return null;
        }
        $exponent = hexdec(bin2hex($e));
        if ($exponent < 3 || $exponent >= 2 ** 31 || $exponent % 2 === 0) {
            return null;
        }
        return self::from('RSA', Der::rsaPublic($n, $e), ['e' => $jwk['e'], 'kty' => 'RSA', 'n' => $jwk['n']]);
    }

    private static function edwards(array $jwk): ?self
    {
        $x = Encoding::fromBase64Url($jwk['x'] ?? null);
        if (($jwk['crv'] ?? null) !== 'Ed25519' || $x === null || strlen($x) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            return null;
        }
        return new self('Ed25519', $x, Encoding::hash(Encoding::json(['crv' => 'Ed25519', 'kty' => 'OKP', 'x' => $jwk['x']])));
    }

    private static function from(string $kind, string $pem, array $members): ?self
    {
        $key = openssl_pkey_get_public($pem);
        return $key === false ? null : new self($kind, $key, Encoding::hash(Encoding::json($members)));
    }
}
