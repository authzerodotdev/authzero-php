<?php

declare(strict_types=1);

namespace AuthZero;

interface Store
{
    public function get(string $key): ?string;

    public function set(string $key, #[\SensitiveParameter] string $value, int $seconds): void;

    public function add(string $key, int $seconds): bool;

    public function remove(string $key): void;
}
