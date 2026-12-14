/*
 * Diceware-style passphrase generator.
 * Word list: 256 short English words (~8 bits per word), chosen with
 * crypto.getRandomValues. 8 words ~= 64 bits of entropy.
 */

const RAW_WORDS = `
amber anchor apple arrow ashen atlas autumn axis badge baker bamboo banjo
barrel basalt beacon beetle bishop bison blade blanket blaze bloom bolt border
boulder bramble brass breeze brick bridge bronze brook brush bubble bucket
buffalo bugle bunker burrow cabin cactus camel candle canoe canyon carbon
cargo carrot castle cedar cello chalk cherry chess chimney chrome cinder
circle citrus clay cliff clover coast cobalt coil comet compass copper coral
cosmic cotton cougar crater cricket crown crystal cube cypress dagger daisy
delta denim desert diamond diesel dolphin donut dragon drift drum dune eagle
earth echo ember emerald engine falcon feather fern ferry fiber field finch
flame flint flower flute forest fossil frost galaxy garden garlic gecko geyser
ginger glacier glass globe glove gold granite grape grass gravel green grove
guitar hammer harbor hazel helmet heron honey hornet horse hotel hunter
iceberg igloo indigo iris island ivory jacket jaguar jasper jelly jewel jigsaw
jungle kayak kernel kettle kiwi knight koala ladder lagoon lantern lava leaf
lemon lens leopard lily linen lion lizard lobster lotus lumber lunar lynx
magnet mango maple marble marsh meadow melody mesa mint mirror monsoon moose
mosaic moss motor mountain mushroom nebula nickel night north nova nutmeg
oasis ocean olive onyx opal orbit orchid osprey otter oxide paddle palace
palm panda paper parrot pebble pelican penguin pepper petal piano pigeon
pillar pine pixel plasma plum polar pond poppy prairie prism pulsar puppy
quartz quill rabbit radar rain raven reef rhino ribbon ridge river robin
rocket rose ruby saddle sage salmon sand sapphire saturn scarf scroll shadow
shell ship silver sky slate snow solar sparrow spike spirit spruce spy star
steel stone storm summit sun swan tiger timber topaz tower trail tulip tundra
turtle umber valley vapor velvet violet volcano walnut wave whale wheat
willow wind wolf wood yarrow yonder zebra zenith zephyr zinc zodiac
`;

// A word that sits inside the common-password blocklist would make the app call
// its own generated passphrase weak. Drop those words from the pool.
const BLOCKED = ["dragon", "shadow"];

export const WORDS = [...new Set(RAW_WORDS.trim().split(/\s+/))]
  .filter(Boolean)
  .filter((word) => !BLOCKED.some((bad) => word.includes(bad)));

export const WORDS_PER_PASSPHRASE = 8;
export const ENTROPY_BITS = Math.floor(Math.log2(WORDS.length) * WORDS_PER_PASSPHRASE);

export function generatePassphrase(wordCount = WORDS_PER_PASSPHRASE) {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || !cryptoObj.getRandomValues) {
    throw new Error("WebCrypto is not available.");
  }
  const count = Math.max(4, Math.min(16, wordCount));
  // One random uint32 per word; modulo bias is below 2^-24 for a 256 word list.
  const random = new Uint32Array(count);
  cryptoObj.getRandomValues(random);
  const picked = [];
  for (let i = 0; i < count; i += 1) {
    picked.push(WORDS[random[i] % WORDS.length]);
  }
  return picked.join("-");
}
