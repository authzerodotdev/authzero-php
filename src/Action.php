<?php

declare(strict_types=1);

namespace AuthZero;

final readonly class Action implements \JsonSerializable
{
    /** @param array<string, mixed> $properties */
    public function __construct(
        public string $name,
        public array $properties = [],
    ) {
    }

    public function jsonSerialize(): array
    {
        return ['name' => $this->name] + ($this->properties === [] ? [] : ['properties' => (object) $this->properties]);
    }
}
