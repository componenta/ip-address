<?php

declare(strict_types=1);

namespace Componenta\Stdlib\Benchmarks;

use Componenta\Stdlib\IpAddress;
use PhpBench\Attributes as Bench;

#[Bench\BeforeMethods('setUp')]
#[Bench\ParamProviders('provideAddresses')]
#[Bench\Revs(20000)]
#[Bench\Iterations(7)]
final class IpAddressBench
{
    private IpAddress $address;
    private string $text;
    private string $cidr;

    public function provideAddresses(): iterable
    {
        yield 'ipv4-byte' => ['address' => '192.0.2.123', 'cidr' => '192.0.2.0/24'];
        yield 'ipv4-partial' => ['address' => '192.0.2.123', 'cidr' => '192.0.2.0/25'];
        yield 'ipv6-byte' => ['address' => '2001:db8::123', 'cidr' => '2001:db8::/64'];
        yield 'ipv6-partial' => ['address' => '2001:db8::123', 'cidr' => '2001:db8::/73'];
    }

    public function setUp(array $params): void
    {
        $this->text = $params['address'];
        $this->cidr = $params['cidr'];
        $this->address = IpAddress::fromString($this->text);
    }

    public function benchConstruct(): void
    {
        IpAddress::fromString($this->text);
    }

    public function benchCidr(): void
    {
        $this->address->isInRange($this->cidr);
    }

    public function benchExactHost(): void
    {
        $this->address->isInRange($this->text);
    }

    public function benchPublic(): void
    {
        $this->address->isPublic();
    }

    public function benchDecimal(): void
    {
        $this->address->toLong();
    }
}
