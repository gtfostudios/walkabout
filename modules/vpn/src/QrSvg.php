<?php

declare(strict_types=1);

namespace WalkaboutExt\Vpn;

use InvalidArgumentException;

/**
 * Pure-PHP ISO/IEC 18004 QR Code SVG generator (Byte mode, ECC Level M, Versions 1..28).
 *
 * Eliminates external `qrencode` binary dependencies while producing compact single-path SVGs
 * with a white quiet-zone background that scan cleanly in both light and dark themes.
 */
final class QrSvg
{
    /**
     * ISO/IEC 18004 Table 9 ECC Level M block parameters for Versions 1..28:
     * version => [ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data].
     *
     * @var array<int, array{0:int, 1:int, 2:int, 3:int, 4:int}>
     */
    private const array ECC_M_BLOCKS = [
        1  => [10, 1, 16, 0, 0],
        2  => [16, 1, 28, 0, 0],
        3  => [26, 1, 44, 0, 0],
        4  => [18, 2, 32, 0, 0],
        5  => [24, 2, 43, 0, 0],
        6  => [16, 4, 27, 0, 0],
        7  => [18, 4, 31, 0, 0],
        8  => [22, 2, 38, 2, 39],
        9  => [22, 3, 36, 2, 37],
        10 => [26, 4, 43, 1, 44],
        11 => [30, 1, 50, 4, 51],
        12 => [22, 6, 36, 2, 37],
        13 => [22, 8, 37, 1, 38],
        14 => [24, 4, 40, 5, 41],
        15 => [24, 5, 41, 5, 42],
        16 => [28, 7, 45, 3, 46],
        17 => [28, 10, 46, 1, 47],
        18 => [26, 9, 43, 4, 44],
        19 => [26, 3, 44, 11, 45],
        20 => [26, 3, 41, 13, 42],
        21 => [26, 17, 42, 0, 0],
        22 => [28, 17, 46, 0, 0],
        23 => [28, 4, 47, 14, 48],
        24 => [28, 6, 45, 14, 46],
        25 => [28, 8, 47, 13, 48],
        26 => [28, 19, 46, 4, 47],
        27 => [28, 22, 45, 3, 46],
        28 => [28, 3, 45, 23, 46],
    ];

    /**
     * ISO/IEC 18004 Annex E alignment pattern center coordinates for Versions 1..28.
     *
     * @var array<int, list<int>>
     */
    private const array ALIGNMENT_COORDS = [
        1  => [],
        2  => [6, 18],
        3  => [6, 22],
        4  => [6, 26],
        5  => [6, 30],
        6  => [6, 34],
        7  => [6, 22, 38],
        8  => [6, 24, 42],
        9  => [6, 26, 46],
        10 => [6, 28, 50],
        11 => [6, 30, 54],
        12 => [6, 32, 58],
        13 => [6, 34, 62],
        14 => [6, 26, 46, 66],
        15 => [6, 26, 48, 70],
        16 => [6, 26, 50, 74],
        17 => [6, 30, 54, 78],
        18 => [6, 30, 56, 82],
        19 => [6, 30, 58, 86],
        20 => [6, 34, 62, 90],
        21 => [6, 28, 50, 72, 94],
        22 => [6, 26, 50, 74, 98],
        23 => [6, 30, 54, 78, 102],
        24 => [6, 28, 54, 80, 106],
        25 => [6, 32, 58, 84, 110],
        26 => [6, 30, 58, 86, 114],
        27 => [6, 34, 62, 90, 118],
        28 => [6, 26, 50, 74, 98, 122],
    ];

    /** @var list<int>|null */
    private static ?array $gfExp = null;

    /** @var list<int>|null */
    private static ?array $gfLog = null;

    /**
     * Renders a payload string as a self-contained SVG QR code (ECC Level M).
     *
     * @throws InvalidArgumentException When payload is empty, exceeds capacity, or sizing is invalid.
     */
    public static function render(string $payload, int $moduleSize = 4, int $quietZone = 4): string
    {
        if ($moduleSize < 1 || $moduleSize > 64) {
            throw new InvalidArgumentException('QR moduleSize must be between 1 and 64.');
        }
        if ($quietZone < 0 || $quietZone > 32) {
            throw new InvalidArgumentException('QR quietZone must be between 0 and 32.');
        }

        $matrix = self::encodeMatrix($payload);
        $size = count($matrix);
        $dim = ($size + ($quietZone * 2)) * $moduleSize;

        // Merge consecutive dark modules horizontally per row into a single compact SVG path
        $pathParts = [];
        for ($r = 0; $r < $size; $r++) {
            $row = $matrix[$r];
            $c = 0;
            while ($c < $size) {
                if (!$row[$c]) {
                    $c++;
                    continue;
                }
                $start = $c;
                while ($c < $size && $row[$c]) {
                    $c++;
                }
                $runW = ($c - $start) * $moduleSize;
                $x = ($start + $quietZone) * $moduleSize;
                $y = ($r + $quietZone) * $moduleSize;
                $pathParts[] = "M{$x} {$y}h{$runW}v{$moduleSize}h-{$runW}z";
            }
        }

        $d = implode('', $pathParts);

        return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' . $dim . ' ' . $dim
            . '" width="' . $dim . '" height="' . $dim
            . '" role="img" aria-label="WireGuard configuration QR code" shape-rendering="crispEdges">'
            . '<rect width="100%" height="100%" fill="#ffffff"/>'
            . '<path fill="#000000" d="' . $d . '"/>'
            . '</svg>';
    }

    /**
     * Encodes a byte payload into a boolean QR module matrix (true = dark, false = light).
     *
     * @return list<list<bool>>
     * @throws InvalidArgumentException When payload is empty or exceeds Version 28 ECC-M capacity.
     */
    public static function encodeMatrix(string $payload): array
    {
        $len = strlen($payload);
        if ($len === 0) {
            throw new InvalidArgumentException('QR payload cannot be empty.');
        }

        // 1. Select minimum QR version (1..28) that fits mode + length + payload bits at ECC-M
        $version = self::selectVersion($len);
        $size = 17 + (4 * $version);

        // 2. Build padded data codewords, compute RS error correction, and interleave blocks
        $dataCodewords = self::buildDataCodewords($payload, $version);
        $finalCodewords = self::appendAndInterleaveEcc($dataCodewords, $version);

        // 3. Place fixed function patterns (finders, timing, alignment, format/version reserves)
        $modules = array_fill(0, $size, array_fill(0, $size, false));
        $isFunction = array_fill(0, $size, array_fill(0, $size, false));
        self::drawFunctionPatterns($modules, $isFunction, $version, $size);

        // 4. Zigzag-place interleaved codeword bits into all non-function modules
        self::placeCodewords($modules, $isFunction, $finalCodewords, $size);

        // 5. Evaluate all 8 ISO/IEC 18004 mask patterns and pick the lowest penalty mask
        $bestMask = 0;
        $bestPenalty = PHP_INT_MAX;
        $bestMatrix = $modules;

        for ($mask = 0; $mask < 8; $mask++) {
            $candidate = self::applyMask($modules, $isFunction, $mask, $size);
            self::drawFormatBits($candidate, $mask, $size);
            $penalty = self::computePenalty($candidate, $size);
            if ($penalty < $bestPenalty) {
                $bestPenalty = $penalty;
                $bestMask = $mask;
                $bestMatrix = $candidate;
            }
        }

        // Format bits for $bestMask are already drawn into $bestMatrix
        unset($bestMask);

        return $bestMatrix;
    }

    private static function selectVersion(int $byteLength): int
    {
        foreach (self::ECC_M_BLOCKS as $version => [, $g1Blocks, $g1Data, $g2Blocks, $g2Data]) {
            $dataCodewords = ($g1Blocks * $g1Data) + ($g2Blocks * $g2Data);
            $countBits = $version <= 9 ? 8 : 16;
            $requiredBits = 4 + $countBits + ($byteLength * 8);
            if ($requiredBits <= ($dataCodewords * 8)) {
                return $version;
            }
        }

        throw new InvalidArgumentException(
            'QR payload of ' . $byteLength . ' bytes exceeds maximum supported capacity (1182 bytes at ECC Level M).'
        );
    }

    /**
     * @return list<int>
     */
    private static function buildDataCodewords(string $payload, int $version): array
    {
        [, $g1Blocks, $g1Data, $g2Blocks, $g2Data] = self::ECC_M_BLOCKS[$version];
        $capacityBytes = ($g1Blocks * $g1Data) + ($g2Blocks * $g2Data);
        $capacityBits = $capacityBytes * 8;

        $bits = [];
        // Byte mode indicator (0100)
        self::appendBits($bits, 0b0100, 4);

        // Character count indicator (8 bits for v1..9, 16 bits for v10..28)
        $len = strlen($payload);
        self::appendBits($bits, $len, $version <= 9 ? 8 : 16);

        // Raw byte payload
        for ($i = 0; $i < $len; $i++) {
            self::appendBits($bits, ord($payload[$i]), 8);
        }

        // Terminator (up to 4 zero bits)
        $terminatorLen = min(4, $capacityBits - count($bits));
        self::appendBits($bits, 0, $terminatorLen);

        // Pad to byte boundary
        $rem = count($bits) % 8;
        if ($rem !== 0) {
            self::appendBits($bits, 0, 8 - $rem);
        }

        // Pack into bytes
        $codewords = [];
        $bitCount = count($bits);
        for ($i = 0; $i < $bitCount; $i += 8) {
            $byte = ($bits[$i] << 7)
                | ($bits[$i + 1] << 6)
                | ($bits[$i + 2] << 5)
                | ($bits[$i + 3] << 4)
                | ($bits[$i + 4] << 3)
                | ($bits[$i + 5] << 2)
                | ($bits[$i + 6] << 1)
                | $bits[$i + 7];
            $codewords[] = $byte;
        }

        // Pad remaining capacity with alternating 0xEC and 0x11 codewords
        $padIndex = 0;
        while (count($codewords) < $capacityBytes) {
            $codewords[] = ($padIndex % 2 === 0) ? 0xEC : 0x11;
            $padIndex++;
        }

        return $codewords;
    }

    /**
     * @param list<int> $bits
     */
    private static function appendBits(array &$bits, int $value, int $length): void
    {
        for ($i = $length - 1; $i >= 0; $i--) {
            $bits[] = ($value >> $i) & 1;
        }
    }

    /**
     * @param list<int> $dataCodewords
     * @return list<int>
     */
    private static function appendAndInterleaveEcc(array $dataCodewords, int $version): array
    {
        [$ecPerBlock, $g1Blocks, $g1Data, $g2Blocks, $g2Data] = self::ECC_M_BLOCKS[$version];
        $genPoly = self::rsGeneratorPoly($ecPerBlock);

        $dataBlocks = [];
        $ecBlocks = [];
        $offset = 0;

        for ($b = 0; $b < $g1Blocks; $b++) {
            $block = array_slice($dataCodewords, $offset, $g1Data);
            $offset += $g1Data;
            $dataBlocks[] = $block;
            $ecBlocks[] = self::rsComputeRemainder($block, $genPoly);
        }

        for ($b = 0; $b < $g2Blocks; $b++) {
            $block = array_slice($dataCodewords, $offset, $g2Data);
            $offset += $g2Data;
            $dataBlocks[] = $block;
            $ecBlocks[] = self::rsComputeRemainder($block, $genPoly);
        }

        $result = [];
        $maxDataLen = max($g1Data, $g2Data);
        $totalBlocks = count($dataBlocks);

        for ($i = 0; $i < $maxDataLen; $i++) {
            for ($b = 0; $b < $totalBlocks; $b++) {
                if ($i < count($dataBlocks[$b])) {
                    $result[] = $dataBlocks[$b][$i];
                }
            }
        }

        for ($i = 0; $i < $ecPerBlock; $i++) {
            for ($b = 0; $b < $totalBlocks; $b++) {
                $result[] = $ecBlocks[$b][$i];
            }
        }

        return $result;
    }

    private static function initGaloisField(): void
    {
        if (self::$gfExp !== null) {
            return;
        }

        $exp = array_fill(0, 512, 0);
        $log = array_fill(0, 256, 0);
        $x = 1;
        for ($i = 0; $i < 255; $i++) {
            $exp[$i] = $x;
            $log[$x] = $i;
            $x <<= 1;
            if (($x & 0x100) !== 0) {
                $x ^= 0x11D;
            }
        }
        for ($i = 255; $i < 512; $i++) {
            $exp[$i] = $exp[$i - 255];
        }

        self::$gfExp = $exp;
        self::$gfLog = $log;
    }

    private static function gfMul(int $a, int $b): int
    {
        if ($a === 0 || $b === 0) {
            return 0;
        }
        return self::$gfExp[self::$gfLog[$a] + self::$gfLog[$b]];
    }

    /**
     * @return list<int> Generator polynomial coefficients (highest degree first, leading 1 omitted)
     */
    private static function rsGeneratorPoly(int $degree): array
    {
        self::initGaloisField();

        $poly = [1];
        for ($i = 0; $i < $degree; $i++) {
            $root = self::$gfExp[$i];
            $next = array_fill(0, count($poly) + 1, 0);
            for ($j = 0; $j < count($poly); $j++) {
                $next[$j] ^= $poly[$j];
                $next[$j + 1] ^= self::gfMul($poly[$j], $root);
            }
            $poly = $next;
        }

        // Drop leading 1 coefficient (degree $degree) so $poly has exact length $degree
        array_shift($poly);
        return $poly;
    }

    /**
     * @param list<int> $data
     * @param list<int> $genPoly
     * @return list<int>
     */
    private static function rsComputeRemainder(array $data, array $genPoly): array
    {
        $ecLen = count($genPoly);
        $rem = array_fill(0, $ecLen, 0);

        foreach ($data as $byte) {
            $factor = $byte ^ array_shift($rem);
            $rem[] = 0;
            if ($factor !== 0) {
                for ($i = 0; $i < $ecLen; $i++) {
                    $rem[$i] ^= self::gfMul($genPoly[$i], $factor);
                }
            }
        }

        return $rem;
    }

    /**
     * @param list<list<bool>> $modules
     * @param list<list<bool>> $isFunction
     */
    private static function drawFunctionPatterns(array &$modules, array &$isFunction, int $version, int $size): void
    {
        // 1. Timing patterns (row 6 and column 6)
        for ($i = 0; $i < $size; $i++) {
            $dark = ($i % 2 === 0);
            self::setFunctionModule($modules, $isFunction, 6, $i, $dark);
            self::setFunctionModule($modules, $isFunction, $i, 6, $dark);
        }

        // 2. Three 7x7 finder patterns + 1-module white separators
        self::drawFinderPattern($modules, $isFunction, 3, 3, $size);
        self::drawFinderPattern($modules, $isFunction, 3, $size - 4, $size);
        self::drawFinderPattern($modules, $isFunction, $size - 4, 3, $size);

        // 3. Alignment patterns (5x5), skipping the 3 corners overlapping finder patterns
        $coords = self::ALIGNMENT_COORDS[$version];
        $coordCount = count($coords);
        for ($i = 0; $i < $coordCount; $i++) {
            for ($j = 0; $j < $coordCount; $j++) {
                if (($i === 0 && $j === 0)
                    || ($i === 0 && $j === $coordCount - 1)
                    || ($i === $coordCount - 1 && $j === 0)
                ) {
                    continue;
                }
                self::drawAlignmentPattern($modules, $isFunction, $coords[$i], $coords[$j]);
            }
        }

        // 4. Reserve format information modules (actual bits written after mask selection)
        for ($i = 0; $i <= 5; $i++) {
            self::setFunctionModule($modules, $isFunction, 8, $i, false);
            self::setFunctionModule($modules, $isFunction, $i, 8, false);
        }
        self::setFunctionModule($modules, $isFunction, 8, 7, false);
        self::setFunctionModule($modules, $isFunction, 8, 8, false);
        self::setFunctionModule($modules, $isFunction, 7, 8, false);

        for ($i = 0; $i < 7; $i++) {
            self::setFunctionModule($modules, $isFunction, $size - 1 - $i, 8, false);
        }
        for ($i = 0; $i < 8; $i++) {
            self::setFunctionModule($modules, $isFunction, 8, $size - 8 + $i, false);
        }

        // Always-dark module at (row = 4 * version + 9, col = 8)
        self::setFunctionModule($modules, $isFunction, $size - 8, 8, true);

        // 5. Version information blocks for Version 7+ (18-bit BCH(18, 6))
        if ($version >= 7) {
            $rem = $version;
            for ($i = 0; $i < 12; $i++) {
                $rem = ($rem << 1) ^ ((($rem >> 11) & 1) * 0x1F25);
            }
            $bits = ($version << 12) | $rem;
            for ($i = 0; $i < 18; $i++) {
                $dark = (($bits >> $i) & 1) !== 0;
                $a = $size - 11 + ($i % 3);
                $b = intdiv($i, 3);
                self::setFunctionModule($modules, $isFunction, $a, $b, $dark);
                self::setFunctionModule($modules, $isFunction, $b, $a, $dark);
            }
        }
    }

    /**
     * @param list<list<bool>> $modules
     * @param list<list<bool>> $isFunction
     */
    private static function setFunctionModule(
        array &$modules,
        array &$isFunction,
        int $row,
        int $col,
        bool $isDark
    ): void {
        $modules[$row][$col] = $isDark;
        $isFunction[$row][$col] = true;
    }

    /**
     * @param list<list<bool>> $modules
     * @param list<list<bool>> $isFunction
     */
    private static function drawFinderPattern(
        array &$modules,
        array &$isFunction,
        int $centerRow,
        int $centerCol,
        int $size
    ): void {
        for ($dy = -4; $dy <= 4; $dy++) {
            for ($dx = -4; $dx <= 4; $dx++) {
                $r = $centerRow + $dy;
                $c = $centerCol + $dx;
                if ($r < 0 || $r >= $size || $c < 0 || $c >= $size) {
                    continue;
                }
                $dist = max(abs($dx), abs($dy));
                $isDark = ($dist !== 2 && $dist !== 4);
                self::setFunctionModule($modules, $isFunction, $r, $c, $isDark);
            }
        }
    }

    /**
     * @param list<list<bool>> $modules
     * @param list<list<bool>> $isFunction
     */
    private static function drawAlignmentPattern(
        array &$modules,
        array &$isFunction,
        int $centerRow,
        int $centerCol
    ): void {
        for ($dy = -2; $dy <= 2; $dy++) {
            for ($dx = -2; $dx <= 2; $dx++) {
                $isDark = max(abs($dx), abs($dy)) !== 1;
                self::setFunctionModule($modules, $isFunction, $centerRow + $dy, $centerCol + $dx, $isDark);
            }
        }
    }

    /**
     * @param list<list<bool>> $modules
     * @param list<list<bool>> $isFunction
     * @param list<int> $codewords
     */
    private static function placeCodewords(
        array &$modules,
        array $isFunction,
        array $codewords,
        int $size
    ): void {
        $bitIndex = 0;
        $totalBits = count($codewords) * 8;
        $upward = true;

        for ($right = $size - 1; $right >= 1; $right -= 2) {
            if ($right === 6) {
                $right = 5;
            }
            for ($step = 0; $step < $size; $step++) {
                $row = $upward ? ($size - 1 - $step) : $step;
                for ($offset = 0; $offset < 2; $offset++) {
                    $col = $right - $offset;
                    if ($isFunction[$row][$col]) {
                        continue;
                    }
                    $dark = false;
                    if ($bitIndex < $totalBits) {
                        $byte = $codewords[$bitIndex >> 3];
                        $dark = (($byte >> (7 - ($bitIndex & 7))) & 1) !== 0;
                        $bitIndex++;
                    }
                    $modules[$row][$col] = $dark;
                }
            }
            $upward = !$upward;
        }
    }

    /**
     * @param list<list<bool>> $modules
     * @param list<list<bool>> $isFunction
     * @return list<list<bool>>
     */
    private static function applyMask(array $modules, array $isFunction, int $mask, int $size): array
    {
        $out = $modules;
        for ($r = 0; $r < $size; $r++) {
            for ($c = 0; $c < $size; $c++) {
                if ($isFunction[$r][$c]) {
                    continue;
                }
                $invert = match ($mask) {
                    0 => (($r + $c) % 2) === 0,
                    1 => ($r % 2) === 0,
                    2 => ($c % 3) === 0,
                    3 => (($r + $c) % 3) === 0,
                    4 => ((intdiv($r, 2) + intdiv($c, 3)) % 2) === 0,
                    5 => ((($r * $c) % 2) + (($r * $c) % 3)) === 0,
                    6 => (((($r * $c) % 2) + (($r * $c) % 3)) % 2) === 0,
                    7 => (((($r + $c) % 2) + (($r * $c) % 3)) % 2) === 0,
                    default => false,
                };
                if ($invert) {
                    $out[$r][$c] = !$out[$r][$c];
                }
            }
        }
        return $out;
    }

    /**
     * Writes 15-bit BCH(15, 5) format information for ECC Level M (00) + mask (0..7).
     *
     * @param list<list<bool>> $modules
     */
    private static function drawFormatBits(array &$modules, int $mask, int $size): void
    {
        // ECC Level M format indicator is 00 -> 5-bit data is simply $mask
        $data = $mask & 0x07;
        $rem = $data;
        for ($i = 0; $i < 10; $i++) {
            $rem = ($rem << 1) ^ ((($rem >> 9) & 1) * 0x537);
        }
        $bits = (($data << 10) | $rem) ^ 0x5412;

        // Helper: bit 14 is MSB, bit 0 is LSB (ISO/IEC 18004 Figure 25)
        // Copy 1: around top-left finder
        for ($i = 0; $i <= 5; $i++) {
            $modules[8][$i] = (($bits >> (14 - $i)) & 1) !== 0;
        }
        $modules[8][7] = (($bits >> 8) & 1) !== 0;
        $modules[8][8] = (($bits >> 7) & 1) !== 0;
        $modules[7][8] = (($bits >> 6) & 1) !== 0;
        for ($i = 0; $i <= 5; $i++) {
            $modules[5 - $i][8] = (($bits >> (5 - $i)) & 1) !== 0;
        }

        // Copy 2: bottom-left vertical (bits 14..8) and top-right horizontal (bits 7..0)
        for ($i = 0; $i < 7; $i++) {
            $modules[$size - 1 - $i][8] = (($bits >> (14 - $i)) & 1) !== 0;
        }
        for ($i = 0; $i < 8; $i++) {
            $modules[8][$size - 8 + $i] = (($bits >> (7 - $i)) & 1) !== 0;
        }
    }

    /**
     * Evaluates all 4 ISO/IEC 18004 mask penalty rules (N1 runs, N2 2x2 blocks, N3 finder-like, N4 balance).
     *
     * @param list<list<bool>> $modules
     */
    private static function computePenalty(array $modules, int $size): int
    {
        $penalty = 0;

        // 1. N1 & N3 across rows
        for ($r = 0; $r < $size; $r++) {
            $row = $modules[$r];
            $runColor = $row[0];
            $runLen = 1;
            for ($c = 1; $c < $size; $c++) {
                if ($row[$c] === $runColor) {
                    $runLen++;
                } else {
                    if ($runLen >= 5) {
                        $penalty += 3 + ($runLen - 5);
                    }
                    $runColor = $row[$c];
                    $runLen = 1;
                }
            }
            if ($runLen >= 5) {
                $penalty += 3 + ($runLen - 5);
            }

            for ($c = 0; $c <= $size - 11; $c++) {
                if (self::matchesFinderLikeRow($row, $c)) {
                    $penalty += 40;
                }
            }
        }

        // 2. N1 & N3 across columns
        for ($c = 0; $c < $size; $c++) {
            $runColor = $modules[0][$c];
            $runLen = 1;
            for ($r = 1; $r < $size; $r++) {
                if ($modules[$r][$c] === $runColor) {
                    $runLen++;
                } else {
                    if ($runLen >= 5) {
                        $penalty += 3 + ($runLen - 5);
                    }
                    $runColor = $modules[$r][$c];
                    $runLen = 1;
                }
            }
            if ($runLen >= 5) {
                $penalty += 3 + ($runLen - 5);
            }

            for ($r = 0; $r <= $size - 11; $r++) {
                if (self::matchesFinderLikeCol($modules, $r, $c)) {
                    $penalty += 40;
                }
            }
        }

        // 3. N2: 2x2 same-color blocks + count dark modules for N4
        $darkCount = 0;
        for ($r = 0; $r < $size; $r++) {
            for ($c = 0; $c < $size; $c++) {
                $color = $modules[$r][$c];
                if ($color) {
                    $darkCount++;
                }
                if ($r < $size - 1 && $c < $size - 1
                    && $color === $modules[$r][$c + 1]
                    && $color === $modules[$r + 1][$c]
                    && $color === $modules[$r + 1][$c + 1]
                ) {
                    $penalty += 3;
                }
            }
        }

        // 4. N4: dark/light balance deviation from 50% in 5% steps
        $total = $size * $size;
        $k = intdiv(abs(($darkCount * 20) - ($total * 10)), $total);
        $penalty += $k * 10;

        return $penalty;
    }

    /**
     * @param list<bool> $row
     */
    private static function matchesFinderLikeRow(array $row, int $c): bool
    {
        // Pattern 1: 10111010000
        if ($row[$c] && !$row[$c + 1] && $row[$c + 2] && $row[$c + 3] && $row[$c + 4]
            && !$row[$c + 5] && $row[$c + 6] && !$row[$c + 7] && !$row[$c + 8] && !$row[$c + 9] && !$row[$c + 10]
        ) {
            return true;
        }
        // Pattern 2: 00001011101
        if (!$row[$c] && !$row[$c + 1] && !$row[$c + 2] && !$row[$c + 3] && $row[$c + 4]
            && !$row[$c + 5] && $row[$c + 6] && $row[$c + 7] && $row[$c + 8] && !$row[$c + 9] && $row[$c + 10]
        ) {
            return true;
        }
        return false;
    }

    /**
     * @param list<list<bool>> $modules
     */
    private static function matchesFinderLikeCol(array $modules, int $r, int $c): bool
    {
        if ($modules[$r][$c] && !$modules[$r + 1][$c] && $modules[$r + 2][$c] && $modules[$r + 3][$c]
            && $modules[$r + 4][$c] && !$modules[$r + 5][$c] && $modules[$r + 6][$c]
            && !$modules[$r + 7][$c] && !$modules[$r + 8][$c] && !$modules[$r + 9][$c] && !$modules[$r + 10][$c]
        ) {
            return true;
        }
        if (!$modules[$r][$c] && !$modules[$r + 1][$c] && !$modules[$r + 2][$c] && !$modules[$r + 3][$c]
            && $modules[$r + 4][$c] && !$modules[$r + 5][$c] && $modules[$r + 6][$c]
            && $modules[$r + 7][$c] && $modules[$r + 8][$c] && !$modules[$r + 9][$c] && $modules[$r + 10][$c]
        ) {
            return true;
        }
        return false;
    }
}
