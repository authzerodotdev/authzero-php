<?php

declare(strict_types=1);

namespace AuthZero;

/**
 * @phpstan-type PlanUse array{route: string, operations: list<string>}
 * @phpstan-type Settings array{name?: string, instructions?: string, domain?: string, plans?: list<PlanUse>}
 * @phpstan-type Tool array{name: string, title: string, says: string, route: string, state: 'draft'|'open'|'not_given', changes: bool, scopes: list<string>, latest_version: int, published_version?: int, created_at: string}
 * @phpstan-type Server array{key: string, name: string, instructions: string, paused: bool, url: string, domain: string, routes: list<array{route: string, permissions: list<string>}>, tools: list<Tool>, plans: list<array{route: string, operations: list<string>, closed: list<string>}>, warnings: list<array{code: 'many_tools'|'similar_tools', tools?: list<string>}>, created_at: string}
 * @phpstan-type ToolProblem array{at: string, message: string}
 * @phpstan-type ToolCheck array{problems: list<ToolProblem>, weak: list<ToolProblem>, definition?: array<string, mixed>}
 * @phpstan-type Operation array{operation: string, method: string, path: string, says?: string, tool?: string, reason?: string}
 * @phpstan-type ApiDescription array{title: string, version: string, server: string, operations: list<Operation>, unnamed: int, unfit: list<array{mcp_server: string, tool: string, version: int, problems: list<ToolProblem>}>, created_at: string}
 * @phpstan-type Plan array{id: string, route: string, source: array<string, mixed>, uses: int, first_used_at: string, last_used_at: string}
 */
final readonly class McpServers
{
    private const TOOL_NOT_FOUND = 'mcp_tool_not_found';

    private string $base;

    /** @internal */
    public function __construct(private Service $service, string $base, string $application)
    {
        $this->base = $base . self::path(['applications', $application, 'relay']);
    }

    /** @return list<Server> */
    public function list(): array
    {
        return $this->call('GET', ['mcp-servers'])['mcp_servers'] ?? [];
    }

    /** @return Server */
    public function get(string $key): array
    {
        return $this->call('GET', ['mcp-servers', $key]);
    }

    /**
     * @param Settings&array{key: string} $server
     * @return Server
     */
    public function create(array $server): array
    {
        return $this->call('POST', ['mcp-servers'], $server);
    }

    /**
     * @param Settings&array{paused?: bool} $changes
     * @return Server
     */
    public function change(string $key, array $changes): array
    {
        return $this->call('PATCH', ['mcp-servers', $key], $changes);
    }

    public function delete(string $key): void
    {
        $this->call('DELETE', ['mcp-servers', $key]);
    }

    /** @return ApiDescription */
    public function describeApi(string $route, string $openApi): array
    {
        return $this->call('PUT', ['routes', $route, 'api-description'], ['document' => $openApi]);
    }

    /** @param list<string> $permissions */
    public function allow(string $key, string $route, array $permissions): void
    {
        $this->call('PUT', ['routes', $route, 'mcp-servers', $key], ['permissions' => array_values($permissions)]);
    }

    public function disallow(string $key, string $route): void
    {
        $this->call('DELETE', ['routes', $route, 'mcp-servers', $key]);
    }

    public function draft(string $route, string $operation): \stdClass
    {
        return $this->source(['routes', $route, 'api-description', 'operations', $operation]);
    }

    /** @return ToolCheck */
    public function check(string $route, array|object $source): array
    {
        return $this->call('POST', ['routes', $route, 'api-description', 'check'], ['source' => $source]);
    }

    /** @return Tool */
    public function publish(string $key, string $route, array|object $source): array
    {
        $name = ((array) $source)['name'] ?? null;
        if (!is_string($name) || $name === '') {
            throw new \InvalidArgumentException('a tool is an object with a name');
        }
        $tools = ['mcp-servers', $key, 'tools'];
        $tool = [...$tools, $name];
        $body = ['route' => $route, 'source' => $source];
        try {
            $version = $this->call('POST', [...$tool, 'versions'], $body)['version'] ?? null;
        } catch (Problem $problem) {
            if ($problem->problemCode !== self::TOOL_NOT_FOUND) {
                throw $problem;
            }
            $this->call('POST', $tools, $body);
            $version = 1;
        }
        return $this->call('PUT', [...$tool, 'publication'], ['version' => $version]);
    }

    public function version(string $key, string $tool, int $version): \stdClass
    {
        return $this->source(['mcp-servers', $key, 'tools', $tool, 'versions', (string) $version]);
    }

    public function unpublish(string $key, string $tool): void
    {
        $this->call('DELETE', ['mcp-servers', $key, 'tools', $tool, 'publication']);
    }

    public function deleteTool(string $key, string $tool): void
    {
        $this->call('DELETE', ['mcp-servers', $key, 'tools', $tool]);
    }

    /** @return list<Plan> */
    public function plans(string $key): array
    {
        return $this->call('GET', ['mcp-servers', $key, 'plans'])['plans'] ?? [];
    }

    public function forgetPlan(string $key, string $plan): void
    {
        $this->call('DELETE', ['mcp-servers', $key, 'plans', $plan]);
    }

    /** @param list<string> $parts */
    private function call(string $method, array $parts, ?array $body = null): array
    {
        return $this->service->call($method, $this->base . self::path($parts), $body) ?? [];
    }

    /** @param list<string> $parts */
    private function source(array $parts): \stdClass
    {
        $said = json_decode($this->service->send('GET', $this->base . self::path($parts))->body);
        $source = $said instanceof \stdClass ? $said->source ?? null : null;
        return $source instanceof \stdClass ? $source : throw new \RuntimeException('the answer is not the expected JSON');
    }

    /** @param list<string> $parts */
    private static function path(array $parts): string
    {
        foreach ($parts as $part) {
            if (in_array($part, ['', '.', '..'], true)) {
                throw new \InvalidArgumentException('a key or a name cannot be empty');
            }
        }
        return '/' . implode('/', array_map(rawurlencode(...), $parts));
    }
}
