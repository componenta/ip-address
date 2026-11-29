<?php

declare(strict_types=1);

namespace Componenta\Stdlib\Tests;

use Componenta\Stdlib\IpAddress;

// Independent sample values from the IANA special-purpose registries,
// 2025-10-09 snapshot. True for global assignments; false for false, N/A,
// deprecated and unassigned IPv6 space under the documented package policy.
// IPv4-mapped addresses deliberately follow the embedded IPv4 classification.
it('follows special-purpose reachability and more-specific exceptions', function (string $text, bool $expected): void {
    expect(IpAddress::fromString($text)->isPublic())->toBe($expected);
})->with([
    ['0.0.0.0', false], ['0.255.255.255', false], ['1.0.0.0', true],
    ['10.0.0.0', false], ['10.255.255.255', false],
    ['100.63.255.255', true], ['100.64.0.0', false], ['100.127.255.255', false], ['100.128.0.0', true],
    ['127.0.0.0', false], ['127.255.255.255', false],
    ['169.254.0.0', false], ['169.254.255.255', false],
    ['172.16.0.0', false], ['172.31.255.255', false],
    ['191.255.255.255', true], ['192.0.0.0', false], ['192.0.0.7', false],
    ['192.0.0.8', false], ['192.0.0.9', true], ['192.0.0.10', true],
    ['192.0.0.11', false], ['192.0.0.170', false], ['192.0.0.171', false],
    ['192.0.0.255', false], ['192.0.1.0', true],
    ['192.0.2.0', false], ['192.0.2.255', false], ['192.0.3.0', true],
    ['192.31.196.0', true], ['192.31.196.255', true], ['192.52.193.0', true],
    ['192.88.98.255', true], ['192.88.99.0', false], ['192.88.99.2', false],
    ['192.88.99.255', false], ['192.88.100.0', true],
    ['192.168.0.0', false], ['192.168.255.255', false], ['192.175.48.0', true],
    ['198.17.255.255', true], ['198.18.0.0', false], ['198.19.255.255', false], ['198.20.0.0', true],
    ['198.51.100.0', false], ['198.51.100.255', false],
    ['203.0.113.0', false], ['203.0.113.255', false],
    ['223.255.255.255', true], ['224.0.0.0', false], ['239.255.255.255', false],
    ['240.0.0.0', false], ['255.255.255.255', false],
    ['::', false], ['::1', false], ['::2', false],
    ['::ffff:8.8.8.8', true], ['::ffff:192.0.0.9', true], ['::ffff:192.0.0.11', false],
    ['::ffff:127.0.0.1', false], ['::ffff:224.0.0.1', false],
    ['64:ff9a:ffff:ffff:ffff:ffff:ffff:ffff', false],
    ['64:ff9b::', true], ['64:ff9b::ffff:ffff', true], ['64:ff9b::1:0:0', false],
    ['64:ff9b:1::', false], ['100::', false], ['100:0:0:1::', false],
    ['1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', false], ['2000::', true],
    ['2001::', false], ['2001:1::', false], ['2001:1::1', true], ['2001:1::2', true],
    ['2001:1::3', true], ['2001:1::4', false], ['2001:2::', false],
    ['2001:3::', true], ['2001:3:ffff:ffff:ffff:ffff:ffff:ffff', true],
    ['2001:4:111:ffff:ffff:ffff:ffff:ffff', false], ['2001:4:112::', true],
    ['2001:4:112:ffff:ffff:ffff:ffff:ffff', true], ['2001:4:113::', false],
    ['2001:10::', false], ['2001:1f:ffff:ffff:ffff:ffff:ffff:ffff', false],
    ['2001:20::', true], ['2001:2f:ffff:ffff:ffff:ffff:ffff:ffff', true],
    ['2001:30::', true], ['2001:3f:ffff:ffff:ffff:ffff:ffff:ffff', true], ['2001:40::', false],
    ['2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff', false], ['2001:200::', true],
    ['2001:db8::', false], ['2001:db8:ffff:ffff:ffff:ffff:ffff:ffff', false], ['2001:db9::', true],
    ['2002::', false], ['2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff', false], ['2003::', true],
    ['2620:4f:8000::', true], ['3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff', true],
    ['3fff::', false], ['3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff', false], ['3fff:1000::', true],
    ['4000::', false], ['5f00::', false], ['fc00::', false], ['fdff::', false], ['fe80::', false], ['ff00::', false],
]);
