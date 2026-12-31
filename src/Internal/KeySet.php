<?php

declare(strict_types=1);

namespace AuthZero\Internal;

use AuthZero\Store;

final class KeySet
{
    private const FRESH = 300;
    private const USABLE = 3600;
    private const INTERVAL = 60;
    private const RETRY = 5;
    private const MAX_KEYS = 100;

    private readonly Keep $kept;
    private readonly Keep $tried;
    private ?\Throwable $failure = null;

    public function __construct(
        Store $store,
        private readonly Transport $transport,
        private readonly \Closure $now,
        private readonly string $name,
        private readonly \Closure $locate,
    ) {
        $this->kept = Keep::open($store, 'keys');
        $this->tried = Keep::open($store, 'tried');
    }

    public function find(callable $matches): mixed
    {
        $now = ($this->now)();
        $kept = $this->kept->get($this->name);
        [$keys, $loaded] = is_array($kept['keys'] ?? null) ? [$kept['keys'], $kept['loaded'] ?? 0] : [null, 0];
        $fresh = $keys !== null && $now - $loaded < self::FRESH;
        $found = $fresh ? $matches($keys) : null;
        if ($found) {
            return $found;
        }
        $tried = $this->tried->get($this->name)['at'] ?? null;
        if ($tried === null || $now - $tried >= ($fresh ? self::INTERVAL : self::RETRY)) {
            $this->tried->set($this->name, ['at' => $now], self::INTERVAL);
            try {
                $keys = $this->load();
                $loaded = $now;
                $this->failure = null;
                $this->kept->set($this->name, ['keys' => $keys, 'loaded' => $now], self::USABLE);
            } catch (\Throwable $e) {
                $this->failure = $e;
            }
        }
        if ($keys !== null && $now - $loaded < self::USABLE) {
            return $matches($keys);
        }
        throw new \RuntimeException($this->failure?->getMessage() ?? 'the keys are too old', 0, $this->failure);
    }

    /** @return list<array<string, mixed>> */
    private function load(): array
    {
        $address = ($this->locate)();
        $reply = $this->transport->send('GET', $address);
        $keys = $reply->object()['keys'] ?? null;
        if ($reply->status !== 200 || !is_array($keys) || !array_is_list($keys) || count($keys) > self::MAX_KEYS || array_filter($keys, Encoding::isObject(...)) !== $keys) {
            throw new \RuntimeException("{$address} answered {$reply->status} and no key set");
        }
        return $keys;
    }
}
