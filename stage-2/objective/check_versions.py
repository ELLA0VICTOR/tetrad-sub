"""Compare generated and boundary version spellings to the supplied world oracle."""

import random
from itertools import product

import world_2
from versions import ECOSYSTEMS, parse


CASES = {
    "plain": ("0.0.0", "1.9.0", "1.10.0", "1.01.0", "1000000000.0.0"),
    "wren": ("2.0.0-rc.1", "2.0.0", "2.0.0-2", "2.0.0-a", "2.0.0-2.3",
             "2.0.0+build.00", "2.0.0-02", "2.0.0-1000000000", "2.0.0-1000000000a"),
    "heron": ("9.0", "1!0.1", "2.0", "2.0.0", "0!2.0", "2.0.dev0", "2a0", "2b0",
              "2rc1", "2.0.post0", "2.00", "2.0.0.0.0.0"),
    "crane": ("1.0~rc1-1", "1.0-1", "0:1.0-01", "1.0", "1.0-00", "1.0-~",
              "1.0-a", "1.0-a0", "1.0-A", "1.0-.", "1.0-+", "1.0000000000"),
}


def check(ecosystem, texts, randomizer):
    valid = []
    for spelling in texts:
        key = parse(ecosystem, spelling)
        try:
            world_2.order(ecosystem, spelling)
        except ValueError:
            assert key is None, (ecosystem, spelling)
        else:
            assert key is not None, (ecosystem, spelling)
            valid.append(spelling)
    boundary_cases = [text for text in CASES[ecosystem] if text in valid]
    random_pairs = [(randomizer.choice(valid), randomizer.choice(valid)) for _ in range(30000)]
    pairs = [*product(boundary_cases, repeat=2), *random_pairs]
    for left, right in pairs:
        assert (parse(ecosystem, left) < parse(ecosystem, right)) == (
            world_2.order(ecosystem, left) < world_2.order(ecosystem, right)
        ), (ecosystem, left, right)
        assert (parse(ecosystem, left) == parse(ecosystem, right)) == (
            world_2.same(ecosystem, left, right)
        ), (ecosystem, left, right)
    print(f"{ecosystem}: {len(texts)} validation inputs, {len(pairs)} ordering/equality pairs")


def main():
    rng = random.Random(421)
    generator = world_2.Quarter(421, 4, 2, 8, 40)
    for ecosystem in ECOSYSTEMS:
        name = f"{ecosystem}/check"
        release = generator.first(name)
        texts = list(CASES[ecosystem])
        for _ in range(1000):
            release = generator.bump(name, release, rng)
            variant = generator.spelled(name, release)
            texts.extend((release, variant))
            index = rng.randrange(len(variant) + 1)
            character = rng.choice("01AZ.!:-+~_é\n")
            texts.append(variant[:index] + character + variant[index:])
        texts.extend(("", "0" * 64, "0" * 65, "é", "１.０.０"))
        check(ecosystem, texts, rng)
        assert parse(ecosystem, None) is None
        assert parse(ecosystem, []) is None


if __name__ == "__main__":
    main()
