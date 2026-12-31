<?php

declare(strict_types=1);

namespace AuthZero;

final class MemoryStore implements Store
{
    private const CLEAN_AT = 1024;
    private const MAX_VALUES = 10_000;

    private array $values = [];
    private array $seen = [];
    private int $clean = self::CLEAN_AT;
    private readonly \Closure $now;

    public function __construct(?callable $now = null)
    {
        $this->now = ($now ?? static fn (): float => microtime(true))(...);
    }

    public function get(string $key): ?string
    {
        [$value, $until] = $this->values[$key] ?? [null, 0];
        return ($this->now)() < $until ? $value->getValue() : null;
    }

    public function set(string $key, #[\SensitiveParameter] string $value, int $seconds): void
    {
        $now = ($this->now)();
        if (count($this->values) >= self::MAX_VALUES) {
            $this->values = array_filter($this->values, static fn (array $v): bool => $now < $v[1]);
            if (count($this->values) >= self::MAX_VALUES) {
                $this->values = [];
            }
        }
        $this->values[$key] = [new \SensitiveParameterValue($value), $now + $seconds];
    }

    public function add(string $key, int $seconds): bool
    {
        $now = ($this->now)();
        if ($now < ($this->seen[$key] ?? $now)) {
            return false;
        }
        if (count($this->seen) >= $this->clean) {
            $this->seen = array_filter($this->seen, static fn (int|float $until): bool => $now < $until);
            $this->clean = max(self::CLEAN_AT, 2 * count($this->seen));
        }
        $this->seen[$key] = $now + $seconds;
        return true;
    }

    public function remove(string $key): void
    {
        unset($this->values[$key], $this->seen[$key]);
    }
}
