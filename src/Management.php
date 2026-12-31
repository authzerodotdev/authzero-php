<?php

declare(strict_types=1);

namespace AuthZero;

final readonly class Management
{
    private Service $service;
    private string $base;

    /**
     * @param string|array<string, mixed>|null $privateKey
     * @param list<string> $scopes
     * @param (callable(Http\Request): Http\Response)|null $http
     * @param (callable(): (int|float))|null $now
     */
    public function __construct(
        string $clientId,
        #[\SensitiveParameter] ?string $clientSecret = null,
        #[\SensitiveParameter] string|array|null $privateKey = null,
        string $issuer = 'https://console.authzero.dev',
        ?string $resource = null,
        array $scopes = ['op:manage'],
        ?Store $store = null,
        ?callable $http = null,
        ?callable $now = null,
    ) {
        $this->service = new Service($issuer, $clientId, $clientSecret, $privateKey, $resource ?? "{$issuer}/api", $scopes, true, $store, $http, $now);
        $this->base = "{$issuer}/api/v1";
    }

    /** @return array<string, mixed>|null */
    public function call(string $method, string $path, #[\SensitiveParameter] array|object|null $body = null): ?array
    {
        if (!str_starts_with($path, '/')) {
            throw new \InvalidArgumentException('the path has to begin with a slash, such as /applications');
        }
        foreach (explode('/', substr($path, 1, strcspn($path, '?#') - 1)) as $part) {
            if (in_array(rawurldecode($part), ['', '.', '..'], true)) {
                throw new \InvalidArgumentException('a part of the path cannot be empty or only dots');
            }
        }
        return $this->service->call($method, $this->base . $path, $body);
    }

    public function mcpServers(string $application): McpServers
    {
        return new McpServers($this->service, $this->base, $application);
    }
}
