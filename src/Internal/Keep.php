<?php

declare(strict_types=1);

namespace AuthZero\Internal;

use AuthZero\MemoryStore;
use AuthZero\Store;

final readonly class Keep
{
    private function __construct(
        private Store $store,
        private string $prefix,
        private ?\SensitiveParameterValue $key,
    ) {
    }

    public static function open(Store $store, string $prefix): self
    {
        return new self($store, $prefix, null);
    }

    public static function sealed(Store $store, string $prefix, #[\SensitiveParameter] string $secret): self
    {
        $key = hash_hkdf('sha256', $secret, SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES, 'authzero store v1');
        return new self($store, $prefix, new \SensitiveParameterValue($key));
    }

    public static function seen(?Store $given, callable $now, string $sapi = PHP_SAPI): Store
    {
        if ($given === null && $sapi !== 'cli' && $sapi !== 'phpdbg') {
            throw new \LogicException('used proofs and deliveries have to be remembered longer than one request, so give a store that all requests share');
        }
        return $given ?? new MemoryStore($now);
    }

    public function get(string $id): ?array
    {
        $name = $this->name($id);
        $value = $this->store->get($name);
        if ($value !== null && $this->key !== null) {
            $value = $this->unseal($name, $value);
        }
        return $value === null ? null : Encoding::object($value);
    }

    public function set(string $id, #[\SensitiveParameter] array $value, int $seconds): void
    {
        $name = $this->name($id);
        $value = Encoding::json($value);
        $this->store->set($name, $this->key === null ? $value : $this->seal($name, $value), max(1, $seconds));
    }

    public function remove(string $id): void
    {
        $this->store->remove($this->name($id));
    }

    private function name(string $id): string
    {
        return "authzero:{$this->prefix}:" . Encoding::hash($id);
    }

    private function seal(string $name, #[\SensitiveParameter] string $value): string
    {
        $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        return base64_encode($nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($value, $name, $nonce, $this->key->getValue()));
    }

    private function unseal(string $name, #[\SensitiveParameter] string $sealed): ?string
    {
        $size = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
        $raw = Encoding::fromBase64($sealed);
        if ($raw === null || strlen($raw) < $size + SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES) {
            return null;
        }
        $value = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(substr($raw, $size), $name, substr($raw, 0, $size), $this->key->getValue());
        return $value === false ? null : $value;
    }
}
