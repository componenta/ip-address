<?php

declare(strict_types=1);

namespace Componenta\Stdlib\Tests;

use Componenta\Stdlib\IpAddress;
use Componenta\Stdlib\IpNetwork;
use Componenta\Stdlib\IpVersion;
use InvalidArgumentException;

// RFC 4291 §§2.2–2.3 and RFC 5952 §4: literal known-good textual forms,
// including legal noncanonical input. Section 5 mixed notation is tested
// for IPv4-mapped addresses, not enforced for every translation prefix.
it('accepts RFC IPv6 text forms and produces canonical hexadecimal spelling', function (string $input, string $expected): void {
    $address = IpAddress::fromString($input);

    expect($address->value)->toBe($expected)
        ->and((string) $address)->toBe($expected)
        ->and($address->jsonSerialize())->toBe($expected)
        ->and($address->isV6())->toBeTrue()
        ->and($address->isV4())->toBeFalse()
        ->and(IpAddress::isValid($input))->toBeTrue()
        ->and(IpAddress::isValidV6($input))->toBeTrue()
        ->and(IpAddress::isValidV4($input))->toBeFalse()
        ->and(IpAddress::tryFromString($input)?->equals($address))->toBeTrue();
})->with([
    'expanded' => ['2001:0DB8:0000:0000:0008:0800:200C:417A', '2001:db8::8:800:200c:417a'],
    'longest-run' => ['2001:0:0:1:0:0:0:1', '2001:0:0:1::1'],
    'first-tied-run' => ['2001:DB8:0:0:1:0:0:1', '2001:db8::1:0:0:1'],
    'single-zero' => ['2001:db8::1:1:1:1:1', '2001:db8:0:1:1:1:1:1'],
    'leading-zero-run' => ['0:0:0:0:1:2:3:4', '::1:2:3:4'],
    'trailing-zero-run' => ['2001:DB8:1:2:0:0:0:0', '2001:db8:1:2::'],
    'no-zero-run' => ['ABCD:EF01:2345:6789:ABCD:EF01:2345:6789', 'abcd:ef01:2345:6789:abcd:ef01:2345:6789'],
    'unspecified' => ['0:0:0:0:0:0:0:0', '::'],
    'loopback' => ['0:0:0:0:0:0:0:1', '::1'],
    'mapped-mixed' => ['0:0:0:0:0:FFFF:129.144.52.38', '::ffff:129.144.52.38'],
    'mapped-hex' => ['::FFFF:8190:3426', '::ffff:129.144.52.38'],
]);

it('rejects malformed address syntax through every public parser', function (string $input): void {
    expect(IpAddress::isValid($input))->toBeFalse()
        ->and(IpAddress::isValidV4($input))->toBeFalse()
        ->and(IpAddress::isValidV6($input))->toBeFalse()
        ->and(IpAddress::tryFromString($input))->toBeNull()
        ->and(fn () => IpAddress::fromString($input))->toThrow(InvalidArgumentException::class)
        ->and(IpNetwork::tryFromString($input))->toBeNull();
})->with([
    'empty' => [''],
    'spaces-only' => ['   '],
    'tab' => ["\t192.0.2.1"],
    'newline' => ["::1\n"],
    'NUL-prefix' => ["\0::1"],
    'NUL-middle' => ["::\0" . "1"],
    'IPv4-leading-zero' => ['192.000.2.1'],
    'IPv4-short' => ['127.1'],
    'IPv4-integer' => ['2130706433'],
    'IPv4-hex' => ['0x7f000001'],
    'IPv4-octal' => ['0177.0.0.1'],
    'IPv4-out-of-range' => ['256.0.0.1'],
    'IPv6-double-compression' => ['2001::db8::1'],
    'IPv6-empty-field' => ['2001:::1'],
    'IPv6-too-many-fields' => ['1:2:3:4:5:6:7:8:9'],
    'IPv6-too-few-fields' => ['1:2:3:4:5:6:7'],
    'IPv6-oversized-field' => ['10000::1'],
    'IPv6-nonhex-field' => ['gggg::1'],
    'IPv6-mixed-invalid' => ['::ffff:192.0.2.256'],
    'IPv6-zone' => ['fe80::1%eth0'],
    'bracketed-literal' => ['[::1]'],
    'host-with-port' => ['192.0.2.1:443'],
]);

it('implements the RFC 4291 example prefix without confusing trailing and leading zeroes', function (): void {
    foreach (['2001:0DB8:0000:CD30:0000:0000:0000:0000/60', '2001:0DB8::CD30:0:0:0:0/60', '2001:0DB8:0:CD30::/60'] as $input) {
        $network = IpNetwork::fromString($input);
        expect((string) $network)->toBe('2001:db8:0:cd30::/60')
            ->and($network->contains('2001:db8:0:cd3f:ffff:ffff:ffff:ffff'))->toBeTrue()
            ->and($network->contains('2001:db8:0:cd40::'))->toBeFalse();
    }
    // These spellings do not denote the RFC's example prefix.
    expect(IpNetwork::tryFromString('2001:0DB8:0:CD3/60'))->toBeNull()
        ->and((string) IpNetwork::fromString('2001:0DB8::CD30/60'))->toBe('2001:db8::/60')
        ->and((string) IpNetwork::fromString('2001:0DB8::CD3/60'))->toBe('2001:db8::/60');
});

it('keeps binary family equality distinct from explicitly mapped equality', function (): void {
    $v4 = IpAddress::fromString('192.0.2.1');
    $mapped = IpAddress::fromString('::ffff:c000:201');
    $native = IpAddress::fromString('2001:db8::c000:201');

    expect($v4->version)->toBe(IpVersion::V4)
        ->and($mapped->version)->toBe(IpVersion::V6)
        ->and($v4->isV6())->toBeFalse()
        ->and(IpAddress::isValidV6($v4->value))->toBeFalse()
        ->and($v4->equals($mapped))->toBeFalse()
        ->and($mapped->equals($v4))->toBeFalse()
        ->and($v4->equalsCanonical($mapped))->toBeTrue()
        ->and($mapped->equalsCanonical($v4))->toBeTrue()
        ->and($v4->equalsCanonical($native))->toBeFalse()
        ->and($v4->toMappedV6()->equals($mapped))->toBeTrue()
        ->and($mapped->toMappedV6())->toBe($mapped)
        ->and($native->toMappedV6())->toBe($native)
        ->and($mapped->isInRange('::ffff:192.0.2.1'))->toBeTrue()
        ->and($mapped->isInRange('::FFFF:C000:201'))->toBeTrue()
        ->and($mapped->isInRange('192.0.2.1'))->toBeFalse()
        ->and($v4->isInAnyRange([]))->toBeFalse();
});

// Literal boundary cases from RFC 1918, RFC 4193, RFC 4291, RFC 3927 and
// RFC 1112. The booleans describe classifications, not reachability.
it('classifies address categories at their boundaries', function (string $text, bool $private, bool $loopback, bool $linkLocal, bool $multicast): void {
    $ip = IpAddress::fromString($text);

    expect($ip->isPrivate())->toBe($private)
        ->and($ip->isLoopback())->toBe($loopback)
        ->and($ip->isLinkLocal())->toBe($linkLocal)
        ->and($ip->isMulticast())->toBe($multicast);
})->with([
    ['9.255.255.255', false, false, false, false],
    ['10.0.0.0', true, false, false, false],
    ['10.255.255.255', true, false, false, false],
    ['11.0.0.0', false, false, false, false],
    ['172.15.255.255', false, false, false, false],
    ['172.16.0.0', true, false, false, false],
    ['172.31.255.255', true, false, false, false],
    ['172.32.0.0', false, false, false, false],
    ['192.167.255.255', false, false, false, false],
    ['192.168.0.0', true, false, false, false],
    ['192.168.255.255', true, false, false, false],
    ['192.169.0.0', false, false, false, false],
    ['126.255.255.255', false, false, false, false],
    ['127.0.0.0', false, true, false, false],
    ['127.255.255.255', false, true, false, false],
    ['128.0.0.0', false, false, false, false],
    ['169.253.255.255', false, false, false, false],
    ['169.254.0.0', false, false, true, false],
    ['169.254.255.255', false, false, true, false],
    ['169.255.0.0', false, false, false, false],
    ['223.255.255.255', false, false, false, false],
    ['224.0.0.0', false, false, false, true],
    ['239.255.255.255', false, false, false, true],
    ['240.0.0.0', false, false, false, false],
    ['::', false, false, false, false],
    ['::1', false, true, false, false],
    ['::2', false, false, false, false],
    ['fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', false, false, false, false],
    ['fc00::', true, false, false, false],
    ['fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', true, false, false, false],
    ['fe00::', false, false, false, false],
    ['fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff', false, false, false, false],
    ['fe80::', false, false, true, false],
    ['febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff', false, false, true, false],
    ['fec0::', false, false, false, false],
    ['feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', false, false, false, false],
    ['ff00::', false, false, false, true],
    ['ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', false, false, false, true],
    ['::ffff:10.0.0.1', true, false, false, false],
    ['::ffff:127.0.0.1', false, true, false, false],
    ['::ffff:169.254.0.1', false, false, true, false],
    ['::ffff:224.0.0.1', false, false, false, true],
]);

it('preserves the documented masking and string conversion of both families', function (string $input, string $masked): void {
    $ip = IpAddress::fromString($input);
    expect($ip->masked())->toBe($masked)
        ->and(json_decode(json_encode($ip, JSON_THROW_ON_ERROR), true, flags: JSON_THROW_ON_ERROR))->toBe($ip->value);
})->with([
    ['192.0.2.123', '192.0.2.***'],
    ['2001:db8::1234', '2001:db8::****'],
    ['2001:db8:1:2:3:4:5:abcd', '2001:db8:1:2:3:4:5:****'],
    ['::ffff:192.0.2.123', '::ffff:192.0.2.***'],
]);


it('allows only ordinary surrounding spaces in address factories and validators', function (string $input, string $expected, bool $v4): void {
    $ip = IpAddress::fromString($input);
    expect($ip->value)->toBe($expected)
        ->and(IpAddress::tryFromString($input)?->equals($ip))->toBeTrue()
        ->and(IpAddress::isValid($input))->toBeTrue()
        ->and(IpAddress::isValidV4($input))->toBe($v4)
        ->and(IpAddress::isValidV6($input))->toBe(!$v4)
        ->and(IpNetwork::isValid($input))->toBeFalse()
        ->and($ip->isInRange($input))->toBeFalse();
})->with([
    'IPv4' => [' 192.0.2.1 ', '192.0.2.1', true],
    'IPv6' => [' 2001:DB8::1 ', '2001:db8::1', false],
]);

it('does not reflect oversized or control-containing input in address exceptions', function (string $input): void {
    try {
        IpAddress::fromString($input);
    } catch (InvalidArgumentException $error) {
        expect($error->getMessage())->toBe('Invalid IP address.')
            ->and(IpAddress::tryFromString($input))->toBeNull();
        return;
    }

    $this->fail('An invalid IP address must be rejected.');
})->with([
    'oversized' => [str_repeat('f', 100000)],
    'newline' => ["192.0.2.1\nunexpected"],
    'NUL' => ["192.0.2.1\0"],
    'escape' => ["\x1b[31m"],
    'DEL' => ["192.0.2.1\x7f"],
    'non-ASCII' => ["192.0.2.1\xff"],
]);

it('keeps the distinct empty and ordinary invalid address diagnostics', function (): void {
    expect(fn () => IpAddress::fromString('   '))->toThrow(InvalidArgumentException::class, 'IP address cannot be empty')
        ->and(fn () => IpAddress::fromString('not-an-ip'))->toThrow(InvalidArgumentException::class, 'Invalid IP address: not-an-ip');
});
