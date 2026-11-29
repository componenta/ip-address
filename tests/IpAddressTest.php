<?php

declare(strict_types=1);

namespace Componenta\Stdlib\Tests;

use Componenta\Stdlib\IpAddress;
use Componenta\Stdlib\IpVersion;

it('normalizes and classifies IPv4 addresses', function (): void {
    $ip = IpAddress::fromString('192.168.1.10');

    expect((string) $ip)->toBe('192.168.1.10')
        ->and($ip->version)->toBe(IpVersion::V4)
        ->and($ip->isV4())->toBeTrue()
        ->and($ip->isPrivate())->toBeTrue()
        ->and($ip->isPublic())->toBeFalse()
        ->and($ip->isInRange('192.168.1.0/24'))->toBeTrue();
});

it('normalizes and compares IPv6 addresses canonically', function (): void {
    $ipv4 = IpAddress::fromString('127.0.0.1');
    $mapped = IpAddress::fromString('::ffff:127.0.0.1');

    expect($mapped->version)->toBe(IpVersion::V6)
        ->and($ipv4->equals($mapped))->toBeFalse()
        ->and($ipv4->equalsCanonical($mapped))->toBeTrue();
});

it('rejects invalid addresses and offers nullable construction', function (): void {
    expect(fn () => IpAddress::fromString('not-an-ip'))->toThrow(\InvalidArgumentException::class)
        ->and(IpAddress::tryFromString('not-an-ip'))->toBeNull()
        ->and(IpAddress::isValid('8.8.8.8'))->toBeTrue();
});


it('rejects non-global unicast and multicast addresses', function (string $ip): void {
    expect(IpAddress::fromString($ip)->isPublic())->toBeFalse();
})->with(['0.0.0.0', '100.64.0.1', '192.0.2.1', '198.18.0.1', '224.0.0.1', '240.0.0.1', '::1', '::ffff:127.0.0.1', '2001:db8::1', '3fff::1', '5f00::1', 'ff02::1']);

it('recognizes ordinary global addresses', function (string $ip): void {
    expect(IpAddress::fromString($ip)->isPublic())->toBeTrue();
})->with(['8.8.8.8', '2001:4860::1', '192.0.0.9', '192.0.0.10']);

it('classifies mapped IPv4 addresses consistently without changing their version', function (): void {
    $ip = IpAddress::fromString('::ffff:127.0.0.1');
    expect($ip->isV6())->toBeTrue()
        ->and($ip->isLoopback())->toBeTrue()
        ->and($ip->isPublic())->toBeFalse()
        ->and($ip->isInRange('127.0.0.0/8'))->toBeFalse()
        ->and($ip->masked())->toBe('::ffff:127.0.0.***');
});

it('checks exact and partial byte CIDR boundaries', function (): void {
    expect(IpAddress::fromString('192.168.1.127')->isInRange('192.168.1.0/25'))->toBeTrue()
        ->and(IpAddress::fromString('192.168.1.128')->isInRange('192.168.1.0/25'))->toBeFalse()
        ->and(IpAddress::fromString('2001:db8:8000::')->isInRange('2001:db8::/33'))->toBeFalse()
        ->and(IpAddress::fromString('2001:db8:7fff::')->isInRange('2001:db8::/33'))->toBeTrue()
        ->and(IpAddress::fromString('::1')->isInRange('::/0'))->toBeTrue()
        ->and(IpAddress::fromString('::1')->isInRange('::/129'))->toBeFalse();
});

it('tracks special-purpose IANA ranges and more-specific exceptions', function (string $ip, bool $expected): void {
    expect(IpAddress::fromString($ip)->isPublic())->toBe($expected);
})->with([
    ['192.88.99.1', false], ['192.88.99.2', false], ['192.0.0.8', false],
    ['192.0.0.9', true], ['192.0.0.10', true], ['192.0.0.11', false],
    ['::2', false], ['64:ff9b::1', true], ['64:ff9b:1::1', false],
    ['100:0:0:1::1', false], ['2001:1::3', true], ['2001:3::1', true],
    ['2001:4:112::1', true], ['2001:20::1', true], ['2001:30::1', true],
    ['2001:2::1', false], ['2002::1', false], ['fec0::1', false],
    ['4000::1', false], ['::ffff:8.8.8.8', true],
]);

it('rejects NUL bytes consistently in all input paths', function (): void {
    $bad = "127.0.0.1\0";
    expect(IpAddress::tryFromString($bad))->toBeNull()
        ->and(IpAddress::isValid($bad))->toBeFalse()
        ->and(IpAddress::isValidV4($bad))->toBeFalse()
        ->and(IpAddress::fromString('127.0.0.1')->isInRange($bad))->toBeFalse();
});

it('converts complete IPv4 and IPv6 addresses to exact unsigned decimal strings without GMP', function (string $ip, string $expected): void {
    expect(IpAddress::fromString($ip)->toLong())->toBe($expected);
})->with([
    ['0.0.0.0', '0'],
    ['0.0.0.1', '1'],
    ['0.15.66.64', '1000000'],
    ['127.255.255.255', '2147483647'],
    ['128.0.0.0', '2147483648'],
    ['255.255.255.255', '4294967295'],
    ['::', '0'],
    ['::1', '1'],
    ['::ffff:192.0.2.1', '281473902969345'],
    ['::ffff:255.255.255.255', '281474976710655'],
    ['::ffff:ffff:ffff:ffff', '18446744073709551615'],
    ['0:0:0:1::', '18446744073709551616'],
    ['8000::', '170141183460469231731687303715884105728'],
    ['ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', '340282366920938463463374607431768211455'],
    ['2001:db8::1', '42540766411282592856903984951653826561'],
]);

it('matches every CIDR prefix length against an independent bit string oracle', function (): void {
    $toBits = static fn(string $packed): string => implode('', array_map(
        static fn(string $byte): string => str_pad(decbin(ord($byte)), 8, '0', STR_PAD_LEFT),
        str_split($packed),
    ));

    foreach ([4, 16] as $length) {
        for ($i = 0; $i < 16; ++$i) {
            $packed = substr(hash('sha256', "address:$length:$i", true), 0, $length);
            $other = substr(hash('sha256', "network:$length:$i", true), 0, $length);
            $address = IpAddress::fromString(inet_ntop($packed));
            $addressBits = $toBits($packed);

            expect($address->toBinary())->toBe($packed);

            foreach ([$packed, $other] as $network) {
                $networkBits = $toBits($network);
                $networkText = inet_ntop($network);
                for ($prefix = 0; $prefix <= $length * 8; ++$prefix) {
                    $expected = substr($addressBits, 0, $prefix) === substr($networkBits, 0, $prefix);
                    expect($address->isInRange($networkText . '/' . $prefix))->toBe($expected);
                }
            }
        }
    }
});


it('restores both native serialized address formats and preserves the current wire representation', function (): void {
    $class = IpAddress::class;
    $packedKey = "\0" . $class . "\0packed";
    $encode = static function (array $properties) use ($class): string {
        return 'O:' . strlen($class) . ':"' . $class . '":' . substr(serialize($properties), 2);
    };

    foreach (['192.0.2.123', '2001:db8::123', '::ffff:192.0.2.123'] as $text) {
        $address = IpAddress::fromString($text);
        $legacy = ['version' => $address->version, 'value' => $address->value];
        $current = ['version' => $address->version, $packedKey => $address->toBinary(), 'value' => $address->value];

        expect(serialize($address))->toBe($encode($current));
        foreach ([$legacy, $current] as $properties) {
            $restored = unserialize($encode($properties));
            expect($restored)->toBeInstanceOf(IpAddress::class)
                ->and($restored->equals($address))->toBeTrue()
                ->and($restored->toBinary())->toBe($address->toBinary())
                ->and($restored->version)->toBe($address->version)
                ->and($restored->isPublic())->toBe($address->isPublic());
        }
    }
});

it('rejects inconsistent and malformed serialized address state before using it', function (): void {
    $class = IpAddress::class;
    $packedKey = "\0" . $class . "\0packed";
    $valid = ['value' => '192.0.2.1', 'version' => IpVersion::V4, $packedKey => inet_pton('192.0.2.1')];
    $encode = static fn (array $properties): string =>
        'O:' . strlen($class) . ':"' . $class . '":' . substr(serialize($properties), 2);

    foreach ([
        [],
        ['value' => '192.0.2.1'],
        ['value' => '192.0.2.1', 'version' => 'V4'],
        ['value' => 'not-an-ip', 'version' => IpVersion::V4],
        ['value' => "192.0.2.1\0", 'version' => IpVersion::V4],
        ['value' => ' 192.0.2.1', 'version' => IpVersion::V4],
        array_replace($valid, ['version' => IpVersion::V6]),
        array_replace($valid, [$packedKey => inet_pton('127.0.0.1')]),
        array_replace($valid, [$packedKey => '']),
        array_replace($valid, [$packedKey => null]),
        array_replace($valid, [$packedKey => 1]),
        $valid + ['unexpected' => true],
        ['value' => '192.0.2.1', 'version' => IpVersion::V4, 'packed' => inet_pton('192.0.2.1')],
    ] as $properties) {
        expect(fn () => unserialize($encode($properties)))->toThrow(\InvalidArgumentException::class);
    }

    // Restoring an equivalent IPv6 spelling still produces canonical state.
    $restored = unserialize($encode(['value' => '2001:0DB8:0:0:0:0:0:1', 'version' => IpVersion::V6]));
    expect($restored->value)->toBe('2001:db8::1');
});

it('bounds malformed textual addresses without rejecting the longest valid IPv6 notation', function (): void {
    $longest = 'ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255';
    expect(strlen($longest))->toBe(45)
        ->and(IpAddress::isValidV6($longest))->toBeTrue()
        ->and(IpAddress::tryFromString(str_repeat('f', 100000)))->toBeNull()
        ->and(IpAddress::fromString(' 192.0.2.1 ')->value)->toBe('192.0.2.1');
});
