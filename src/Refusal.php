<?php

declare(strict_types=1);

namespace AuthZero;

final class Refusal extends \RuntimeException
{
    public function __construct(
        public readonly RefusalCode $refusalCode,
        public readonly string $reason,
    ) {
        parent::__construct("{$refusalCode->value}: {$reason}");
        $this->code = $refusalCode->value;
    }
}
