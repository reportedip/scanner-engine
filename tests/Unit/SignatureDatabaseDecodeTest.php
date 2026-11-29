<?php
/**
 * Tests for the p64/d64 decoding of the bundled signatures.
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

use ReportedIP\Scanner\Engine\Signatures\SignatureDatabase;
use ReportedIP\Scanner\Engine\Tests\TestCase;

/**
 * Tests for the p64/d64 decoding of the bundled signatures.
 *
 * The shipped package holds regex patterns and descriptions base64 encoded, so external hoster virus scanners do not
 * flag the plugin directory itself. SignatureDatabase must resolve them transparently when loading, while still
 * accepting unencoded repository and feed signatures.
 */
final class SignatureDatabaseDecodeTest extends TestCase {

	/** @var string */
	private $dataDir;

	protected function setUp(): void {
		parent::setUp();
		$this->dataDir = sys_get_temp_dir() . '/cmsadmins-sigdb-' . uniqid( '', true ) . '/data';
		mkdir( $this->dataDir . '/signatures', 0777, true );
	}

	protected function tearDown(): void {
		foreach ( (array) glob( $this->dataDir . '/signatures/*' ) as $f ) {
			@unlink( (string) $f );
		}
		@rmdir( $this->dataDir . '/signatures' );
		@rmdir( $this->dataDir );
		@rmdir( dirname( $this->dataDir ) );
		parent::tearDown();
	}

	/**
	 * @param array<int, array<string, mixed>> $signatures
	 */
	private function writeCategory( string $category, array $signatures ): void {
		file_put_contents(
			$this->dataDir . '/signatures/' . $category . '.php',
			"<?php\nif (!defined('ABSPATH')) { exit; }\nreturn " . var_export( $signatures, true ) . ";\n"
		);
	}

	/**
	 * Encoded fields are resolved.
	 *
	 * @return void
	 */
	public function test_encoded_fields_are_resolved(): void {
		$pattern     = 'eval\\s*\\(\\s*base64_decode\\(';
		$description = 'Bekannte Backdoor mit eval(base64_decode())';

		$this->writeCategory(
			'backdoor',
			array(
				array(
					'id'       => 'php_backdoor_encoded',
					'p64'      => base64_encode( $pattern ),
					'd64'      => base64_encode( $description ),
					'severity' => 'critical',
					'category' => 'backdoor',
				),
			)
		);

		$db   = new SignatureDatabase( $this->dataDir );
		$sigs = $db->load_category( 'backdoor' );

		self::assertSame( $pattern, $sigs[0]['pattern'] );
		self::assertSame( $description, $sigs[0]['description'] );
		self::assertArrayNotHasKey( 'p64', $sigs[0] );
		self::assertArrayNotHasKey( 'd64', $sigs[0] );
	}

	/**
	 * Plaintext signatures stay unchanged.
	 *
	 * @return void
	 */
	public function test_plaintext_signatures_stay_unchanged(): void {
		$this->writeCategory(
			'shell',
			array(
				array(
					'id'          => 'php_shell_plain',
					'pattern'     => 'shell_exec\\s*\\(',
					'description' => 'Plaintext pattern',
					'severity'    => 'high',
					'category'    => 'shell',
				),
			)
		);

		$db   = new SignatureDatabase( $this->dataDir );
		$sigs = $db->load_category( 'shell' );

		self::assertSame( 'shell_exec\\s*\\(', $sigs[0]['pattern'] );
		self::assertSame( 'Plaintext pattern', $sigs[0]['description'] );
	}
}
