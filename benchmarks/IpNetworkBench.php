<?php

declare(strict_types=1);

namespace Componenta\Stdlib\Benchmarks;

use Componenta\Stdlib\IpAddress;
use Componenta\Stdlib\IpNetwork;
use PhpBench\Attributes as Bench;

#[Bench\BeforeMethods('setUp')]
#[Bench\ParamProviders('provideNetworks')]
#[Bench\Revs(20000)]
#[Bench\Iterations(7)]
final class IpNetworkBench
{
    private IpAddress $address;
    private IpNetwork $network;
    private IpNetwork $nested;
    private string $cidr;
    private string $text;

    public function provideNetworks(): iterable
    {
        yield 'ipv4-byte' => ['address' => '192.0.2.123', 'cidr' => '192.0.2.0/24'];
        yield 'ipv4-partial' => ['address' => '192.0.2.123', 'cidr' => '192.0.2.0/25'];
        yield 'ipv6-byte' => ['address' => '2001:db8::123', 'cidr' => '2001:db8::/64'];
        yield 'ipv6-partial' => ['address' => '2001:db8::123', 'cidr' => '2001:db8::/73'];
        yield 'ipv6-miss' => ['address' => '2001:db9::1', 'cidr' => '2001:db8::/64'];
        yield 'family-mismatch' => ['address' => '192.0.2.123', 'cidr' => '2001:db8::/64'];
    }

    public function setUp(array $params): void
    {
        $this->text = $params['address'];
        $this->cidr = $params['cidr'];
        $this->address = IpAddress::fromString($this->text);
        $this->network = IpNetwork::fromString($this->cidr);
        $this->nested = IpNetwork::fromString($this->text);
    }

    public function benchConstruct(): void
    {
        IpNetwork::fromString($this->cidr);
    }

    public function benchContainsAddress(): void
    {
        $this->network->contains($this->address);
    }

    public function benchContainsString(): void
    {
        $this->network->contains($this->text);
    }

    public function benchRawCidr(): void
    {
        $this->address->isInRange($this->cidr);
    }

    public function benchContainsNetwork(): void
    {
        $this->network->containsNetwork($this->nested);
    }

    public function benchOverlaps(): void
    {
        $this->network->overlaps($this->nested);
    }

    public function benchAddressCount(): void
    {
        $this->network->addressCount();
    }
}
