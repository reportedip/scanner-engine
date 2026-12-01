<?php
/**
 * Pins the shipped (encoded) signature set and the checks of the signature lint.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Tests\Unit
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

namespace ReportedIP\Scanner\Engine\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ReportedIP\Scanner\Engine\Signatures\SignatureLinter;

/**
 * Every file under data/signatures carries encoded fields only, compiles, has no lookarounds and the set keeps its size.
 */
final class ShippedSignaturesTest extends TestCase {

	/**
	 * Number of signatures the package ships (state engine 1.0.6: 68 from 6.5.84 and A9c, 8 from the incident of 2026-11).
	 *
	 * Raise this value deliberately in the same commit that adds a signature, never to make a failing run pass.
	 */
	private const EXPECTED_SIGNATURE_COUNT = 76;

	/**
	 * Name prefix of every fixture directory this test creates inside the system temp directory.
	 */
	private const FIXTURE_PREFIX = 'reportedip-siglint-';

	/**
	 * Fixture directory of the current test.
	 *
	 * @var string
	 */
	private $fixtureDir = '';

	/**
	 * Removes the fixture directory, but only a directory this test created itself.
	 *
	 * Most tests never write a fixture, so fixtureDir stays empty; an unguarded glob over '' . '/*' would then walk the file
	 * system root.
	 *
	 * @return void
	 */
	protected function tearDown(): void {
		parent::tearDown();

		if ( $this->ownsFixture( $this->fixtureDir ) ) {
			$this->removeDirectory( $this->fixtureDir );
		}
	}

	/**
	 * Whether a path is a fixture directory created by this test.
	 *
	 * Both the candidate and the system temp directory are resolved first, so dot segments, symlinks and look-alike names
	 * cannot talk the guard into accepting a foreign directory. The resolved candidate has to be a direct child of the
	 * resolved temp directory whose name starts with the fixture prefix; symlinks are rejected outright.
	 *
	 * @param string $dir Path to check.
	 * @return bool
	 */
	private function ownsFixture( string $dir ): bool {
		if ( '' === $dir || is_link( $dir ) ) {
			return false;
		}

		$resolved = realpath( $dir );
		$temp     = realpath( sys_get_temp_dir() );
		if ( false === $resolved || false === $temp || ! is_dir( $resolved ) ) {
			return false;
		}

		return 0 === strpos( $resolved, $temp . DIRECTORY_SEPARATOR . self::FIXTURE_PREFIX ) && dirname( $resolved ) === $temp;
	}

	/**
	 * Removes a directory with its direct files, or only the link when the path is a symlink; never recurses or follows links.
	 *
	 * Callers pass paths they created themselves.
	 *
	 * @param string $dir Directory or symlink to remove.
	 * @return void
	 */
	private function removeDirectory( string $dir ): void {
		if ( is_link( $dir ) ) {
			@unlink( $dir ) || @rmdir( $dir );
			return;
		}

		$names = is_dir( $dir ) ? scandir( $dir ) : false;
		if ( false === $names ) {
			return;
		}
		foreach ( $names as $name ) {
			if ( is_file( $dir . '/' . $name ) ) {
				@unlink( $dir . '/' . $name );
			}
		}
		@rmdir( $dir );
	}

	/**
	 * A not yet existing path inside the system temp directory.
	 *
	 * @param string $prefix Name prefix.
	 * @return string
	 */
	private function tempPath( string $prefix ): string {
		return sys_get_temp_dir() . '/' . $prefix . uniqid( '', true );
	}

	/**
	 * Absolute path of the shipped signature directory.
	 *
	 * @return string
	 */
	private function shippedDir(): string {
		return dirname( __DIR__, 2 ) . '/data/signatures';
	}

	/**
	 * Writes one fixture file that returns the given entries.
	 *
	 * @param string                           $name    File name.
	 * @param array<int, array<string, mixed>> $entries Entries to return.
	 * @return void
	 */
	private function writeFixture( string $name, array $entries ): void {
		if ( '' === $this->fixtureDir ) {
			$dir = $this->tempPath( self::FIXTURE_PREFIX );
			self::assertTrue( mkdir( $dir, 0777, true ) );
			$this->fixtureDir = $dir;
		}
		file_put_contents( $this->fixtureDir . '/' . $name, "<?php\nreturn " . var_export( $entries, true ) . ";\n" );
	}

	/**
	 * One valid encoded entry.
	 *
	 * @param string $id      Signature id.
	 * @param string $pattern Plain regex body.
	 * @return array<string, string>
	 */
	private function encodedEntry( string $id, string $pattern = 'shell_exec\\s*\\(' ): array {
		return array(
			'id'       => $id,
			'severity' => 'high',
			'category' => 'shell',
			'p64'      => base64_encode( $pattern ),
			'd64'      => base64_encode( 'Fixture signature' ),
		);
	}

	/**
	 * The shipped directory passes the lint without a single problem.
	 *
	 * @return void
	 */
	public function test_shipped_signatures_pass_the_lint(): void {
		self::assertSame( array(), SignatureLinter::lintDirectory( $this->shippedDir() ) );
	}

	/**
	 * The number of shipped signatures is pinned.
	 *
	 * @return void
	 */
	public function test_signature_count_is_pinned(): void {
		$count = 0;
		foreach ( (array) glob( $this->shippedDir() . '/*.php' ) as $file ) {
			$count += count( SignatureLinter::decodeFile( (string) $file ) );
		}

		self::assertSame( self::EXPECTED_SIGNATURE_COUNT, $count, 'Raise EXPECTED_SIGNATURE_COUNT only for a deliberate change.' );
	}

	/**
	 * Every decoded pattern compiles inside the delimiters the engine wraps around it.
	 *
	 * @return void
	 */
	public function test_every_decoded_pattern_compiles(): void {
		foreach ( (array) glob( $this->shippedDir() . '/*.php' ) as $file ) {
			foreach ( SignatureLinter::decodeFile( (string) $file ) as $entry ) {
				self::assertNotFalse( @preg_match( '/' . $entry['pattern'] . '/i', '' ), basename( (string) $file ) . ' ' . $entry['id'] );
			}
		}
	}

	/**
	 * Encoding the decoded entries reproduces every shipped file byte for byte.
	 *
	 * @return void
	 */
	public function test_encode_round_trip_reproduces_the_shipped_files(): void {
		foreach ( (array) glob( $this->shippedDir() . '/*.php' ) as $file ) {
			$rendered = SignatureLinter::renderFile( basename( (string) $file, '.php' ), SignatureLinter::encodeEntries( SignatureLinter::decodeFile( (string) $file ) ) );

			self::assertSame( file_get_contents( (string) $file ), $rendered, basename( (string) $file ) );
		}
	}

	/**
	 * A plain literal, a lookaround and a duplicate id are each reported with the file name.
	 *
	 * @return void
	 */
	public function test_lint_reports_plain_literal_lookaround_and_duplicate_id(): void {
		$this->writeFixture(
			'plain.php',
			array(
				array(
					'id'          => 'plain_one',
					'severity'    => 'high',
					'category'    => 'shell',
					'pattern'     => 'shell_exec',
					'description' => 'Plain literal',
				),
			)
		);
		$this->writeFixture( 'lookaround.php', array( $this->encodedEntry( 'dupe_one', 'foo(?=bar)' ) ) );
		$this->writeFixture( 'second.php', array( $this->encodedEntry( 'dupe_one' ) ) );

		$problems = implode( "\n", SignatureLinter::lintDirectory( $this->fixtureDir ) );

		self::assertMatchesRegularExpression( '/plain\.php#0.*plain/i', $problems );
		self::assertMatchesRegularExpression( '/lookaround\.php#0.*lookaround/i', $problems );
		self::assertMatchesRegularExpression( '/second\.php#0.*duplicate id dupe_one/i', $problems );
		self::assertCount( 3, SignatureLinter::lintDirectory( $this->fixtureDir ), $problems );
	}

	/**
	 * Broken base64, a pattern that does not compile and an unescaped delimiter are reported.
	 *
	 * @return void
	 */
	public function test_lint_reports_undecodable_uncompilable_and_delimiter_breaking_patterns(): void {
		$broken        = $this->encodedEntry( 'broken_base64' );
		$broken['p64'] = '!!not base64!!';
		$this->writeFixture(
			'broken.php',
			array(
				$broken,
				$this->encodedEntry( 'bad_regex', 'foo(' ),
				$this->encodedEntry( 'bad_slash', 'a/b' ),
				$this->encodedEntry( 'escaped_slash_is_fine', 'a\\/b' ),
			)
		);

		$problems = SignatureLinter::lintFile( $this->fixtureDir . '/broken.php' );

		self::assertCount( 3, $problems, implode( "\n", $problems ) );
		self::assertStringContainsString( 'broken.php#0', $problems[0] );
		self::assertStringContainsString( 'base64', $problems[0] );
		self::assertStringContainsString( 'broken.php#1', $problems[1] );
		self::assertStringContainsString( 'compile', $problems[1] );
		self::assertStringContainsString( 'broken.php#2', $problems[2] );
		self::assertStringContainsString( 'unescaped', $problems[2] );
	}

	/**
	 * The teardown guard accepts only a fixture directory of this test, never an empty path, a root or a foreign directory.
	 *
	 * @return void
	 */
	public function test_teardown_guard_accepts_only_own_fixture_directories(): void {
		$this->writeFixture( 'own.php', array() );
		$own   = $this->fixtureDir;
		$decoy = $this->tempPath( 'reportedip-keep-' );
		$trap  = $this->tempPath( self::FIXTURE_PREFIX . 'trap-' );

		try {
			mkdir( $decoy, 0777, true );
			file_put_contents( $decoy . '/keep.txt', 'keep' );
			mkdir( $trap . '/nested', 0777, true );

			self::assertTrue( $this->ownsFixture( $own ) );
			$foreign_paths = array(
				'',
				'/',
				'\\',
				'C:/',
				sys_get_temp_dir(),
				dirname( $decoy ),
				$decoy,
				$decoy . '/keep.txt',
				$own . '/own.php',
				$own . '/..',
				$trap . '/..',
				$trap . '/../..',
				$trap . '/nested',
				$trap . '/nested/../..',
				$this->tempPath( self::FIXTURE_PREFIX ),
			);
			foreach ( $foreign_paths as $foreign ) {
				self::assertFalse( $this->ownsFixture( $foreign ), 'accepted: ' . $foreign );
			}

			$this->fixtureDir = $decoy;
			$this->tearDown();
			self::assertFileExists( $decoy . '/keep.txt', 'teardown touched a directory it did not create' );
			self::assertDirectoryExists( $own );

			$this->fixtureDir = $own;
			$this->tearDown();
			self::assertDirectoryDoesNotExist( $own, 'teardown left its own fixture behind' );
		} finally {
			$this->fixtureDir = $own;
			$this->removeDirectory( $decoy );
			@rmdir( $trap . '/nested' );
			$this->removeDirectory( $trap );
		}
	}

	/**
	 * A symlink with the fixture prefix that points at a foreign directory is rejected and its target stays untouched.
	 *
	 * @return void
	 */
	public function test_teardown_guard_rejects_a_prefixed_symlink_to_a_foreign_directory(): void {
		$decoy = $this->tempPath( 'reportedip-keep-' );
		$link  = $this->tempPath( self::FIXTURE_PREFIX . 'link-' );

		try {
			mkdir( $decoy, 0777, true );
			file_put_contents( $decoy . '/keep.txt', 'keep' );
			if ( ! @symlink( $decoy, $link ) ) {
				self::markTestSkipped( 'This machine does not permit creating symlinks.' );
			}

			self::assertTrue( is_link( $link ) );
			self::assertFalse( $this->ownsFixture( $link ), 'accepted a symlink' );
			self::assertFalse( $this->ownsFixture( $link . '/.' ), 'accepted a path through a symlink' );

			$this->fixtureDir = $link;
			$this->tearDown();
			self::assertFileExists( $decoy . '/keep.txt', 'teardown followed a symlink' );
		} finally {
			$this->fixtureDir = '';
			$this->removeDirectory( $link );
			$this->removeDirectory( $decoy );
		}
	}

	/**
	 * A missing or empty directory is a problem, not a silent pass.
	 *
	 * @return void
	 */
	public function test_lint_fails_on_a_missing_directory(): void {
		self::assertNotSame( array(), SignatureLinter::lintDirectory( sys_get_temp_dir() . '/reportedip-siglint-does-not-exist' ) );
	}
}
