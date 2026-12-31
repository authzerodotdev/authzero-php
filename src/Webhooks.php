<?php

declare(strict_types=1);

namespace AuthZero;

use AuthZero\Http\Headers;
use AuthZero\Internal\Address;
use AuthZero\Internal\Encoding;
use AuthZero\Internal\Keep;
use AuthZero\Internal\KeySet;
use AuthZero\Internal\Transport;

final class Webhooks
{
    private const TOLERANCE = 300;
    private const REMEMBERED = 73 * 3600;
    private const MAX_DELIVERY = 1 << 20;
    private const MIN_SECRET = 16;

    private readonly \SensitiveParameterValue $secrets;
    private readonly array $public;
    private readonly ?KeySet $published;
    private readonly Store $seen;
    private readonly \Closure $now;
    private array $open = [];
    private bool $watching = false;

    /**
     * @param list<string> $keys
     * @param (callable(Http\Request): Http\Response)|null $http
     * @param (callable(): (int|float))|null $now
     */
    public function __construct(
        #[\SensitiveParameter] array $keys = [],
        ?string $keySet = null,
        ?Store $store = null,
        ?callable $http = null,
        ?callable $now = null,
    ) {
        if ($keys === [] && $keySet === null) {
            throw new \InvalidArgumentException('webhooks need a key or the address of a key set');
        }
        $this->now = ($now ?? static fn (): float => microtime(true))(...);
        [$secrets, $public] = [[], []];
        foreach ($keys as $key) {
            [$prefix, $encoded] = explode('_', $key, 2) + [1 => ''];
            $bytes = Encoding::fromBase64($encoded) ?? '';
            if ($prefix === 'whsec' && strlen($bytes) >= self::MIN_SECRET) {
                $secrets[] = $bytes;
            } elseif ($prefix === 'whpk' && strlen($bytes) === SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                $public[] = $bytes;
            } else {
                throw new \InvalidArgumentException('the key of a webhook begins with whsec_ or whpk_');
            }
        }
        $this->secrets = new \SensitiveParameterValue($secrets);
        $this->public = $public;
        $this->seen = Keep::seen($store, $this->now);
        $this->published = $keySet === null ? null : new KeySet(
            $this->seen,
            new Transport($http),
            $this->now,
            'webhooks ' . Address::parse('the key set', $keySet)->text,
            static fn (): string => $keySet,
        );
    }

    /** @param array<string, string|list<string>> $headers */
    public function verify(array $headers, string $body): void
    {
        $id = Headers::one($headers, 'webhook-id');
        $timestamp = Headers::one($headers, 'webhook-timestamp');
        $now = ($this->now)();
        if ($id === '' || preg_match('/^[0-9]{1,12}$/D', $timestamp) !== 1) {
            throw new Refusal(RefusalCode::BadSignature, 'a header is missing');
        }
        if ((int) $timestamp < floor($now) - self::TOLERANCE) {
            throw new Refusal(RefusalCode::TimestampTooOld, 'it was signed more than 5 minutes ago');
        }
        if ((int) $timestamp > floor($now) + self::TOLERANCE) {
            throw new Refusal(RefusalCode::TimestampTooNew, 'it was signed in the future');
        }
        if (!$this->signed("{$id}.{$timestamp}.{$body}", Headers::one($headers, 'webhook-signature'))) {
            throw new Refusal(RefusalCode::BadSignature, 'no signature fits a key');
        }
        if (!$this->seen->add(self::seenId($id), self::REMEMBERED)) {
            throw new Refusal(RefusalCode::DuplicateId, 'it arrived before');
        }
    }

    /**
     * @param array<string, string|list<string>> $headers
     * @param callable(Event): mixed $handle
     */
    public function handle(string $method, array $headers, string $body, callable $handle): Answer
    {
        if ($method !== 'POST') {
            return new Answer(405, ['allow' => 'POST']);
        }
        if (strlen($body) > self::MAX_DELIVERY) {
            return new Answer(400);
        }
        try {
            $this->verify($headers, $body);
        } catch (Refusal $refusal) {
            return new Answer($refusal->refusalCode === RefusalCode::DuplicateId ? 204 : 401);
        } catch (\Throwable) {
            return new Answer(503);
        }
        $id = self::seenId(Headers::one($headers, 'webhook-id'));
        $this->watch();
        $this->open[$id] = true;
        try {
            $handle(Event::read($body));
            return new Answer(204);
        } catch (\Throwable) {
            $this->seen->remove($id);
            return new Answer(500);
        } finally {
            unset($this->open[$id]);
        }
    }

    private function watch(): void
    {
        if (!$this->watching) {
            $this->watching = true;
            register_shutdown_function(function (): void {
                foreach (array_keys($this->open) as $id) {
                    $this->seen->remove($id);
                }
            });
        }
    }

    private static function seenId(string $id): string
    {
        return 'authzero:webhook:' . Encoding::hash($id);
    }

    private function signed(string $message, string $sent): bool
    {
        $asymmetric = [];
        foreach (explode(' ', $sent) as $one) {
            [$version, $encoded] = explode(',', $one, 2) + [1 => ''];
            $given = Encoding::fromBase64($encoded) ?? '';
            if ($version === 'v1') {
                foreach ($this->secrets->getValue() as $secret) {
                    if (hash_equals(hash_hmac('sha256', $message, $secret, true), $given)) {
                        return true;
                    }
                }
            } elseif ($version === 'v1a' && strlen($given) === SODIUM_CRYPTO_SIGN_BYTES) {
                $asymmetric[] = $given;
            }
        }
        foreach ($this->public as $key) {
            if (self::fits($asymmetric, $message, $key)) {
                return true;
            }
        }
        if ($this->published === null || $asymmetric === []) {
            return false;
        }
        return (bool) $this->published->find(static function (array $keys) use ($asymmetric, $message): bool {
            foreach ($keys as $jwk) {
                if (($jwk['kty'] ?? null) !== 'OKP' || ($jwk['crv'] ?? null) !== 'Ed25519' || ($jwk['use'] ?? 'sig') !== 'sig') {
                    continue;
                }
                $x = Encoding::fromBase64Url($jwk['x'] ?? null) ?? '';
                if (strlen($x) === SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES && self::fits($asymmetric, $message, $x)) {
                    return true;
                }
            }
            return false;
        });
    }

    /** @param list<string> $signatures */
    private static function fits(array $signatures, string $message, string $key): bool
    {
        foreach ($signatures as $signature) {
            if (sodium_crypto_sign_verify_detached($signature, $message, $key)) {
                return true;
            }
        }
        return false;
    }
}
