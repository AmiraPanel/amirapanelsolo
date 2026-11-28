const UPPERCASE = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOWERCASE = 'abcdefghijklmnopqrstuvwxyz';
const DIGITS = '0123456789';
const SYMBOLS = '!@#$%^&*';
const ALL_CHARS = UPPERCASE + LOWERCASE + DIGITS + SYMBOLS;

export function generatePassword(length = 16): string {
	const array = new Uint32Array(length);
	crypto.getRandomValues(array);

	// Guarantee at least one of each category
	const guaranteed = [
		UPPERCASE[array[0]! % UPPERCASE.length],
		LOWERCASE[array[1]! % LOWERCASE.length],
		DIGITS[array[2]! % DIGITS.length],
		SYMBOLS[array[3]! % SYMBOLS.length]
	];

	const remaining = Array.from({ length: length - 4 }, (_, i) => {
		return ALL_CHARS[array[i + 4]! % ALL_CHARS.length];
	});

	const combined = [...guaranteed, ...remaining];

	// Fisher-Yates shuffle using crypto random
	const shuffleArray = new Uint32Array(combined.length);
	crypto.getRandomValues(shuffleArray);
	for (let i = combined.length - 1; i > 0; i--) {
		const j = shuffleArray[i]! % (i + 1);
		[combined[i], combined[j]] = [combined[j]!, combined[i]!];
	}

	return combined.join('');
}
