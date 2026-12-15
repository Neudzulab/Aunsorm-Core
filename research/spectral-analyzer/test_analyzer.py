import math
import unittest
from analyzer import LIMIT, bank, fft_score, fresnel, fresnel_score, scaled_energy


class SpectralTests(unittest.TestCase):
    def test_paper_energy(self):
        for m, expected in [(100, .014286), (1000, .089757), (10000, .167679),
                            (100000, .203807), (1000000, .217590)]:
            self.assertAlmostEqual(scaled_energy(m), expected, places=5)
        self.assertLess(abs(scaled_energy(1000000) - LIMIT), .008)

    def test_fft_reference(self):
        for bits in ([1] * 8, [1, -1] * 4, [1, 1, -1, 1, -1, -1, 1, -1]):
            n = len(bits)
            direct = max(abs(sum(v * complex(math.cos(-2 * math.pi * j * k / n),
                         math.sin(-2 * math.pi * j * k / n)) for j, v in enumerate(bits)))
                         for k in range(n // 2 + 1)) / math.sqrt(n)
            self.assertAlmostEqual(fft_score(bits), direct)

    def test_fresnel_reference(self):
        self.assertEqual(fresnel(0), 0)
        self.assertAlmostEqual(fresnel(-1), -fresnel(1))
        w = bank(256)[4]
        self.assertAlmostEqual(fresnel_score(w, [w]), math.sqrt(math.fsum(v*v for v in w)))

    def test_bounds(self):
        for m in (0, 2, 1000001, 3.5):
            with self.assertRaises(ValueError):
                scaled_energy(m)
        for n in (0, 3, 8192):
            with self.assertRaises(ValueError):
                fft_score([1] * n)


if __name__ == '__main__':
    unittest.main()
