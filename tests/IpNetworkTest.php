<?php

declare(strict_types=1);

namespace Componenta\Stdlib\Tests;

use Componenta\Stdlib\IpAddress;
use Componenta\Stdlib\IpNetwork;
use Componenta\Stdlib\IpVersion;
use InvalidArgumentException;

it('normalizes networks, exposes their bounds and matches addresses', function (): void {
    $network = IpNetwork::fromString('192.0.2.123/24');
    expect((string) $network)->toBe('192.0.2.0/24')
        ->and($network->networkAddress->value)->toBe('192.0.2.0')
        ->and($network->prefixLength)->toBe(24)
        ->and($network->version)->toBe(IpVersion::V4)
        ->and($network->lastAddress()->value)->toBe('192.0.2.255')
        ->and($network->netmask()->value)->toBe('255.255.255.0')
        ->and($network->addressCount())->toBe('256')
        ->and($network->contains('192.0.2.0'))->toBeTrue()
        ->and($network->contains(IpAddress::fromString('192.0.2.255')))->toBeTrue()
        ->and($network->contains('192.0.3.0'))->toBeFalse()
        ->and($network->contains(' 192.0.2.1'))->toBeFalse()
        ->and($network->contains('192.0.2.1/32'))->toBeFalse();
});

it('handles IPv6 host bits and partial byte prefixes', function (): void {
    $network = IpNetwork::fromString('2001:DB8:ffff::1234/33');
    expect((string) $network)->toBe('2001:db8:8000::/33')
        ->and($network->version)->toBe(IpVersion::V6)
        ->and($network->lastAddress()->value)->toBe('2001:db8:ffff:ffff:ffff:ffff:ffff:ffff')
        ->and($network->netmask()->value)->toBe('ffff:ffff:8000::')
        ->and($network->contains('2001:db8:7fff::'))->toBeFalse()
        ->and($network->contains('2001:db8:8000::'))->toBeTrue();
});

it('handles zero, full, and point-to-point prefixes and exact address counts', function (string $input, string $normalized, string $last, string $count): void {
    $network = IpNetwork::fromString($input);
    expect((string) $network)->toBe($normalized)
        ->and($network->lastAddress()->value)->toBe($last)
        ->and($network->addressCount())->toBe($count)
        ->and($network->contains($network->networkAddress))->toBeTrue()
        ->and($network->contains($network->lastAddress()))->toBeTrue();
})->with([
    ['255.255.255.255/0', '0.0.0.0/0', '255.255.255.255', '4294967296'],
    ['192.0.2.3/31', '192.0.2.2/31', '192.0.2.3', '2'],
    ['192.0.2.3', '192.0.2.3/32', '192.0.2.3', '1'],
    ['ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/0', '::/0', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', '340282366920938463463374607431768211456'],
    ['2001:db8::123/64', '2001:db8::/64', '2001:db8::ffff:ffff:ffff:ffff', '18446744073709551616'],
    ['2001:db8::3/127', '2001:db8::2/127', '2001:db8::3', '2'],
    ['::1', '::1/128', '::1', '1'],
]);

it('rejects malformed networks through every construction and validation path', function (string $input): void {
    expect(IpNetwork::isValid($input))->toBeFalse()
        ->and(IpNetwork::tryFromString($input))->toBeNull()
        ->and(fn () => IpNetwork::fromString($input))->toThrow(InvalidArgumentException::class);
})->with([
    '', ' ', 'example.com', '192.0.2', '192.000.2.1/24', '192.0.2.1/',
    '192.0.2.1/33', '::/129', '::/-1', '::/+1', '::/01', '::/000',
    '::/1.0', '::/1e2', '::/ 1', '::/1 ', '::/1/2', '::/255',
    '::/99999999999999999999999999', ' ::/0', "::/0\n", "192.0.2.1\0/24",
    "::/1\0", 'fe80::1%eth0/64', '[::1]/128', '192.0.2.1/255.255.255.0',
]);

it('constructs from address values and rejects out-of-family prefix lengths', function (): void {
    $v4 = IpAddress::fromString('192.0.2.222');
    $v6 = IpAddress::fromString('2001:db8::42');
    expect((string) IpNetwork::fromAddress($v4, 24))->toBe('192.0.2.0/24')
        ->and((string) IpNetwork::fromAddress($v6, 64))->toBe('2001:db8::/64')
        ->and(fn () => IpNetwork::fromAddress($v4, -1))->toThrow(InvalidArgumentException::class)
        ->and(fn () => IpNetwork::fromAddress($v4, 33))->toThrow(InvalidArgumentException::class)
        ->and(fn () => IpNetwork::fromAddress($v6, 129))->toThrow(InvalidArgumentException::class);
});

it('keeps IPv4 and IPv4-mapped IPv6 membership strictly separate', function (): void {
    $v4 = IpNetwork::fromString('192.0.2.0/24');
    $mapped = IpNetwork::fromString('::ffff:192.0.2.13/120');
    expect($mapped->version)->toBe(IpVersion::V6)
        ->and($mapped->contains('::ffff:192.0.2.13'))->toBeTrue()
        ->and($mapped->contains('192.0.2.13'))->toBeFalse()
        ->and($v4->contains('::ffff:192.0.2.13'))->toBeFalse()
        ->and($v4->overlaps($mapped))->toBeFalse()
        ->and($mapped->overlaps($v4))->toBeFalse()
        ->and($v4->containsNetwork($mapped))->toBeFalse()
        ->and(IpNetwork::fromString('::/0')->contains('::ffff:192.0.2.13'))->toBeTrue()
        ->and(IpNetwork::fromString('::/0')->contains('192.0.2.13'))->toBeFalse();
});

it('distinguishes containment, overlap, equality and neighboring networks', function (): void {
    $parent = IpNetwork::fromString('192.0.2.0/24');
    $child = IpNetwork::fromString('192.0.2.123/25');
    $neighbor = IpNetwork::fromString('192.0.2.128/25');
    $outside = IpNetwork::fromString('192.0.3.0/24');

    expect($parent->containsNetwork($parent))->toBeTrue()
        ->and($parent->containsNetwork($child))->toBeTrue()
        ->and($child->containsNetwork($parent))->toBeFalse()
        ->and($parent->overlaps($child))->toBeTrue()
        ->and($child->overlaps($parent))->toBeTrue()
        ->and($child->overlaps($neighbor))->toBeFalse()
        ->and($parent->overlaps($outside))->toBeFalse()
        ->and($parent->equals(IpNetwork::fromString('192.0.2.255/24')))->toBeTrue()
        ->and($parent->equals($child))->toBeFalse()
        ->and(IpAddress::fromString('192.0.2.123')->isInRange($child))->toBeTrue()
        ->and(IpAddress::fromString('192.0.2.123')->isInAnyRange([$outside, $child]))->toBeTrue();
});

it('serializes canonical CIDR and validates the restored network', function (): void {
    $network = IpNetwork::fromString('2001:db8::1234/64');
    expect(json_encode($network, JSON_THROW_ON_ERROR))->toBe('"2001:db8::/64"');
    $restored = unserialize(serialize($network));
    expect($restored)->toBeInstanceOf(IpNetwork::class)
        ->and($restored->equals($network))->toBeTrue()
        ->and($restored->lastAddress()->value)->toBe($network->lastAddress()->value)
        ->and($restored->addressCount())->toBe($network->addressCount());

    $reflection = new \ReflectionClass(IpNetwork::class);
    foreach ([[], ['cidr' => 1], ['cidr' => '::/129'], ['cidr' => '::/0', 'prefix' => 128]] as $bad) {
        expect(fn () => $reflection->newInstanceWithoutConstructor()->__unserialize($bad))
            ->toThrow(InvalidArgumentException::class);
    }
});

it('matches an independent bit-string oracle at every IPv4 and IPv6 prefix', function (): void {
    $bits = static fn (string $bytes): string => implode('', array_map(
        static fn (string $byte): string => str_pad(decbin(ord($byte)), 8, '0', STR_PAD_LEFT),
        str_split($bytes),
    ));
    $bytes = static fn (string $bitString): string => implode('', array_map(
        static fn (string $byte): string => chr(bindec($byte)),
        str_split($bitString, 8),
    ));

    foreach ([4, 16] as $length) {
        $width = $length * 8;
        for ($i = 0; $i < 8; $i++) {
            $packed = substr(hash('sha256', "network:$length:$i", true), 0, $length);
            $other = substr(hash('sha256', "address:$length:$i", true), 0, $length);
            $sourceBits = $bits($packed);
            $otherBits = $bits($other);
            $address = IpAddress::fromBinary($other);

            for ($prefix = 0; $prefix <= $width; $prefix++) {
                $common = substr($sourceBits, 0, $prefix);
                $network = IpNetwork::fromAddress(IpAddress::fromBinary($packed), $prefix);
                $first = $bytes($common . str_repeat('0', $width - $prefix));
                $last = $bytes($common . str_repeat('1', $width - $prefix));
                $mask = $bytes(str_repeat('1', $prefix) . str_repeat('0', $width - $prefix));
                $expected = $common === substr($otherBits, 0, $prefix);
                $candidate = IpNetwork::fromAddress($address, min($width, $prefix + 1));

                expect($network->networkAddress->toBinary())->toBe($first)
                    ->and($network->lastAddress()->toBinary())->toBe($last)
                    ->and($network->netmask()->toBinary())->toBe($mask)
                    ->and($network->contains($address))->toBe($expected)
                    ->and($network->containsNetwork($candidate))->toBe($expected)
                    ->and($network->overlaps($candidate))->toBe($expected)
                    ->and($candidate->overlaps($network))->toBe($expected)
                    ->and($address->isInRange(inet_ntop($packed) . '/' . $prefix))->toBe($expected)
                    ->and($address->isInRange($network))->toBe($expected)
                    ->and(IpNetwork::fromString((string) $network)->equals($network))->toBeTrue();
            }
        }
    }
});

it('constructs addresses from packed bytes without changing address family', function (): void {
    foreach (['0.0.0.0', '255.255.255.255', '::', '::1', '::ffff:192.0.2.1', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'] as $text) {
        $address = IpAddress::fromString($text);
        expect(IpAddress::fromBinary($address->toBinary())->equals($address))->toBeTrue();
    }
    foreach ([0, 1, 3, 5, 15, 17] as $length) {
        expect(fn () => IpAddress::fromBinary(str_repeat("\0", $length)))->toThrow(InvalidArgumentException::class);
    }
});
