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
    expect(json_decode(json_encode($network, JSON_THROW_ON_ERROR), true, flags: JSON_THROW_ON_ERROR))
        ->toBe('2001:db8::/64');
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

it('returns exact address counts for every prefix using independent integer golden vectors', function (): void {
    // Values of 2^0 through 2^128, generated with arbitrary-precision integer arithmetic.
    $powers = [
        '1', '2', '4', '8',
        '16', '32', '64', '128',
        '256', '512', '1024', '2048',
        '4096', '8192', '16384', '32768',
        '65536', '131072', '262144', '524288',
        '1048576', '2097152', '4194304', '8388608',
        '16777216', '33554432', '67108864', '134217728',
        '268435456', '536870912', '1073741824', '2147483648',
        '4294967296', '8589934592', '17179869184', '34359738368',
        '68719476736', '137438953472', '274877906944', '549755813888',
        '1099511627776', '2199023255552', '4398046511104', '8796093022208',
        '17592186044416', '35184372088832', '70368744177664', '140737488355328',
        '281474976710656', '562949953421312', '1125899906842624', '2251799813685248',
        '4503599627370496', '9007199254740992', '18014398509481984', '36028797018963968',
        '72057594037927936', '144115188075855872', '288230376151711744', '576460752303423488',
        '1152921504606846976', '2305843009213693952', '4611686018427387904', '9223372036854775808',
        '18446744073709551616', '36893488147419103232', '73786976294838206464', '147573952589676412928',
        '295147905179352825856', '590295810358705651712', '1180591620717411303424', '2361183241434822606848',
        '4722366482869645213696', '9444732965739290427392', '18889465931478580854784', '37778931862957161709568',
        '75557863725914323419136', '151115727451828646838272', '302231454903657293676544', '604462909807314587353088',
        '1208925819614629174706176', '2417851639229258349412352', '4835703278458516698824704', '9671406556917033397649408',
        '19342813113834066795298816', '38685626227668133590597632', '77371252455336267181195264', '154742504910672534362390528',
        '309485009821345068724781056', '618970019642690137449562112', '1237940039285380274899124224', '2475880078570760549798248448',
        '4951760157141521099596496896', '9903520314283042199192993792', '19807040628566084398385987584', '39614081257132168796771975168',
        '79228162514264337593543950336', '158456325028528675187087900672', '316912650057057350374175801344', '633825300114114700748351602688',
        '1267650600228229401496703205376', '2535301200456458802993406410752', '5070602400912917605986812821504', '10141204801825835211973625643008',
        '20282409603651670423947251286016', '40564819207303340847894502572032', '81129638414606681695789005144064', '162259276829213363391578010288128',
        '324518553658426726783156020576256', '649037107316853453566312041152512', '1298074214633706907132624082305024', '2596148429267413814265248164610048',
        '5192296858534827628530496329220096', '10384593717069655257060992658440192', '20769187434139310514121985316880384', '41538374868278621028243970633760768',
        '83076749736557242056487941267521536', '166153499473114484112975882535043072', '332306998946228968225951765070086144', '664613997892457936451903530140172288',
        '1329227995784915872903807060280344576', '2658455991569831745807614120560689152', '5316911983139663491615228241121378304', '10633823966279326983230456482242756608',
        '21267647932558653966460912964485513216', '42535295865117307932921825928971026432', '85070591730234615865843651857942052864', '170141183460469231731687303715884105728',
        '340282366920938463463374607431768211456',
    ];
    foreach (['0.0.0.0' => 32, '::' => 128] as $address => $width) {
        for ($prefix = 0; $prefix <= $width; ++$prefix) {
            $network = IpNetwork::fromString($address . '/' . $prefix);
            expect($network->addressCount())->toBe($powers[$width - $prefix]);
        }
    }
});

it('preserves raw CIDR parsing behavior and nullable construction', function (): void {
    $address = IpAddress::fromString('192.0.2.123');
    foreach (['192.0.2.123', '192.0.2.123/32', '192.0.2.255/24', '0.0.0.0/0'] as $text) {
        expect(IpNetwork::isValid($text))->toBeTrue()
            ->and(IpNetwork::tryFromString($text)->contains($address))->toBeTrue()
            ->and($address->isInRange($text))->toBeTrue();
    }
    foreach (['192.0.2.122', '192.0.2.123/033', '192.0.2.123/+32', ' 192.0.2.123', '192.0.2.123/32 ', '::/0', '::ffff:192.0.2.123/128'] as $text) {
        expect($address->isInRange($text))->toBeFalse();
    }
    expect(IpNetwork::fromString('192.0.2.0/24')->contains("192.0.2.123\0"))->toBeFalse();
});


it('rejects oversized network input while accepting maximum-length IPv6 CIDR text', function (): void {
    $longest = 'ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255/128';
    expect(strlen($longest))->toBe(49)
        ->and(IpNetwork::isValid($longest))->toBeTrue()
        ->and((string) IpNetwork::fromString($longest))->toBe('ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128');

    $address = IpAddress::fromString('192.0.2.1');
    foreach ([str_repeat('f', 100000), '192.0.2.1/' . str_repeat('0', 100000)] as $input) {
        expect(IpNetwork::tryFromString($input))->toBeNull()
            ->and(IpNetwork::isValid($input))->toBeFalse()
            ->and($address->isInRange($input))->toBeFalse();
    }
});


it('matches inclusive endpoints and rejects single-bit neighbors for every prefix', function (): void {
    foreach ([4, 16] as $size) {
        $width = $size * 8;
        foreach (["\0", "\xff", "\xaa", "\x55"] as $byte) {
            $original = IpAddress::fromBinary(str_repeat($byte, $size));

            for ($prefix = 0; $prefix <= $width; ++$prefix) {
                $network = IpNetwork::fromAddress($original, $prefix);
                $lower = $network->networkAddress;
                $upper = $network->lastAddress();
                expect($network->contains($original))->toBeTrue()
                    ->and($network->contains($lower))->toBeTrue()
                    ->and($network->contains($upper))->toBeTrue()
                    ->and($network->contains($lower->value))->toBeTrue()
                    ->and($network->contains($upper->value))->toBeTrue()
                    ->and($original->isInRange((string) $network))->toBeTrue()
                    ->and($network->containsNetwork(IpNetwork::fromAddress($upper, $width)))->toBeTrue();

                if ($prefix === 0) {
                    continue;
                }

                // Flip the last bit of the prefix, not a host bit.
                $neighbor = $lower->toBinary();
                $index = intdiv($prefix - 1, 8);
                $neighbor[$index] = chr(ord($neighbor[$index]) ^ (1 << (7 - (($prefix - 1) % 8))));
                $neighborAddress = IpAddress::fromBinary($neighbor);
                $neighborNetwork = IpNetwork::fromAddress($neighborAddress, $prefix);
                expect($network->contains($neighborAddress))->toBeFalse()
                    ->and($network->contains($neighborAddress->value))->toBeFalse()
                    ->and($neighborAddress->isInRange((string) $network))->toBeFalse()
                    ->and($network->containsNetwork($neighborNetwork))->toBeFalse()
                    ->and($network->overlaps($neighborNetwork))->toBeFalse();
            }
        }
    }
});

it('rejects malformed native serialized networks and preserves initialized readonly state', function (): void {
    $class = IpNetwork::class;
    $encode = static fn (array $properties): string =>
        'O:' . strlen($class) . ':"' . $class . '":' . substr(serialize($properties), 2);

    foreach ([[], ['cidr' => null], ['cidr' => '192.0.2.1/33'], ['cidr' => '::/129'], ['cidr' => "::/0\0"], ['cidr' => '::/0', 'version' => IpVersion::V4]] as $properties) {
        expect(fn () => unserialize($encode($properties)))->toThrow(InvalidArgumentException::class);
    }

    $network = IpNetwork::fromString('192.0.2.123/24');
    expect(fn () => $network->__unserialize(['cidr' => '::/0']))->toThrow(\Error::class)
        ->and((string) $network)->toBe('192.0.2.0/24')
        ->and($network->contains('192.0.2.255'))->toBeTrue()
        ->and($network->contains('::1'))->toBeFalse();
});


it('extracts only IPv4-mapped IPv6 addresses without changing network membership semantics', function (): void {
    foreach (['::ffff:192.0.2.1', '::FFFF:c000:201', '0:0:0:0:0:ffff:c000:201'] as $text) {
        $mapped = IpAddress::fromString($text);
        $embedded = $mapped->mappedV4();
        expect($embedded)->toBeInstanceOf(IpAddress::class)
            ->and($embedded->value)->toBe('192.0.2.1')
            ->and($embedded->version)->toBe(IpVersion::V4)
            ->and($mapped->version)->toBe(IpVersion::V6)
            ->and(IpNetwork::fromString('192.0.2.0/24')->contains($mapped))->toBeFalse()
            ->and(IpNetwork::fromString('192.0.2.0/24')->contains($embedded))->toBeTrue();
    }

    foreach (['192.0.2.1', '::192.0.2.1', '::fffe:c000:201', '64:ff9b::c000:201', '::', '::1'] as $text) {
        expect(IpAddress::fromString($text)->mappedV4())->toBeNull();
    }

    expect(IpAddress::fromString('::ffff:0.0.0.0')->mappedV4()?->value)->toBe('0.0.0.0')
        ->and(IpAddress::fromString('::ffff:255.255.255.255')->mappedV4()?->value)->toBe('255.255.255.255');
});
