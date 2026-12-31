<?php

declare(strict_types=1);

namespace AuthZero\Internal;

final readonly class Address
{
    private const FORM = '~^(https?)://(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(?::([0-9]{1,5}))?(/[^?#]*)?(\?[^#]*)?(#.*)?$~iD';

    private function __construct(
        public string $text,
        public string $scheme,
        public string $host,
        public string $origin,
        public string $path,
        public bool $plain,
    ) {
    }

    public static function read(mixed $text): ?self
    {
        if (!is_string($text) || preg_match('/^[!-\[\]-~]+$/D', $text) !== 1 || preg_match(self::FORM, $text, $m, PREG_UNMATCHED_AS_NULL) !== 1) {
            return null;
        }
        $scheme = strtolower($m[1]);
        $host = strtolower($m[2]);
        $usual = $scheme === 'https' ? 443 : 80;
        $port = (int) ($m[3] ?? $usual);
        if ($port < 1 || $port > 65535) {
            return null;
        }
        $origin = "{$scheme}://{$host}" . ($port === $usual ? '' : ":{$port}");
        return new self($text, $scheme, $host, $origin, $m[4] ?? '', ($m[5] ?? null) === null && ($m[6] ?? null) === null);
    }

    public static function parse(string $name, mixed $text): self
    {
        $a = self::read($text);
        if ($a === null || str_contains($a->text, '#') || $a->scheme !== 'https' && !$a->local()) {
            throw new \InvalidArgumentException("{$name} has to be an https address");
        }
        return $a;
    }

    public static function pathOf(string $address): string
    {
        if (str_starts_with($address, '/')) {
            return substr($address, 0, strcspn($address, '?#'));
        }
        return self::read($address)?->path ?: '/';
    }

    public function target(): string
    {
        return $this->origin . ($this->path === '' ? '/' : $this->path);
    }

    private function local(): bool
    {
        return $this->host === 'localhost' || $this->host === '[::1]' || preg_match('/^127(\.[0-9]{1,3}){3}$/D', $this->host) === 1;
    }
}
