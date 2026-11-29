<?php
/**
 * Command line tool for the bundled signature files: lint, decode and encode.
 *
 * Usage:
 *   php bin/signatures.php lint [dir]                    Checks data/signatures (or dir), exit 1 on any problem.
 *   php bin/signatures.php decode <file>                 Prints the readable form of a signature file to STDOUT.
 *   php bin/signatures.php encode <plain.php> <target.php>  Writes the shipped (base64) form of a readable file.
 *
 * Readable files with plain patterns never belong in the repository, keep them outside the working tree.
 *
 * @package    ReportedIP\Scanner
 * @subpackage Engine\Bin
 * @author     Patrick Schlesinger <1@reportedip.com>
 * @copyright  2025-2026 Patrick Schlesinger
 * @license    GPL-2.0-or-later https://www.gnu.org/licenses/gpl-2.0.html
 * @link       https://github.com/reportedip/scanner-engine
 * @since      1.0.0
 */

declare(strict_types=1);

use ReportedIP\Scanner\Engine\Signatures\SignatureLinter;

if ( 'cli' !== PHP_SAPI ) {
	exit( 1 );
}

if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}

require is_file( dirname( __DIR__ ) . '/vendor/autoload.php' ) ? dirname( __DIR__ ) . '/vendor/autoload.php' : dirname( __DIR__, 3 ) . '/autoload.php';

$usage = "Usage: php bin/signatures.php lint [dir] | decode <file> | encode <plain.php> <target.php>\n";

try {
	switch ( $argv[1] ?? '' ) {
		case 'lint':
			$dir      = $argv[2] ?? dirname( __DIR__ ) . '/data/signatures';
			$problems = SignatureLinter::lintDirectory( $dir );
			if ( array() !== $problems ) {
				fwrite( STDERR, implode( "\n", $problems ) . "\n" . count( $problems ) . " problem(s) in {$dir}\n" );
				exit( 1 );
			}
			$files = (array) glob( rtrim( $dir, '/\\' ) . '/*.php' );
			$total = 0;
			foreach ( $files as $file ) {
				$total += count( SignatureLinter::decodeFile( (string) $file ) );
			}
			fwrite( STDOUT, 'ok: ' . $total . ' signatures in ' . count( $files ) . " files\n" );
			exit( 0 );

		case 'decode':
			if ( empty( $argv[2] ) ) {
				fwrite( STDERR, $usage );
				exit( 2 );
			}
			fwrite( STDOUT, "<?php\nreturn " . var_export( SignatureLinter::decodeFile( $argv[2] ), true ) . ";\n" );
			exit( 0 );

		case 'encode':
			if ( empty( $argv[2] ) || empty( $argv[3] ) ) {
				fwrite( STDERR, $usage );
				exit( 2 );
			}
			$encoded = SignatureLinter::encodeEntries( SignatureLinter::decodeFile( $argv[2] ) );
			if ( false === @file_put_contents( $argv[3], SignatureLinter::renderFile( basename( $argv[3], '.php' ), $encoded ) ) ) {
				fwrite( STDERR, 'cannot write ' . $argv[3] . "\n" );
				exit( 1 );
			}
			$problems = SignatureLinter::lintFile( $argv[3] );
			if ( array() !== $problems ) {
				fwrite( STDERR, implode( "\n", $problems ) . "\n" . count( $problems ) . ' problem(s) in ' . $argv[3] . "\n" );
				exit( 1 );
			}
			fwrite( STDOUT, 'wrote ' . count( $encoded ) . ' signatures to ' . $argv[3] . "\n" );
			exit( 0 );

		default:
			fwrite( STDERR, $usage );
			exit( 2 );
	}
} catch ( InvalidArgumentException $exception ) {
	fwrite( STDERR, 'error: ' . $exception->getMessage() . "\n" );
	exit( 1 );
}
