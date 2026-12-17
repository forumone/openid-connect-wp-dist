<?php
/**
 * JWT validation and verification class.
 *
 * @package   OpenID_Connect_WP
 * @category  Authentication
 * @author    Jonathan Daggerhart <jonathan@daggerhart.com>
 * @copyright 2015-2023 daggerhart
 * @license   http://www.gnu.org/licenses/gpl-2.0.txt GPL-2.0+
 */

namespace F1OpenIDConnectWP;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use WP_Error;

/**
 * OpenID_Connect_WP_JWT_Validator class.
 *
 * Verifies an id_token signature against the identity provider's JWKS and checks its claims.
 *
 * @package  OpenID_Connect_WP
 * @category Authentication
 */
class OpenID_Connect_WP_JWT_Validator {

	/**
	 * Seconds of clock difference allowed between this server and the IDP when checking token times.
	 *
	 * @var int
	 */
	const ALLOWED_CLOCK_SKEW = 60;

	/**
	 * Signature algorithms accepted when a JWKS key does not declare one.
	 *
	 * Only asymmetric algorithms are listed, so a token can never pick an HMAC algorithm.
	 *
	 * @var string[]
	 */
	const ALLOWED_ALGORITHMS = array( 'RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'EdDSA' );

	/**
	 * The JWKS endpoint URL.
	 *
	 * @var string
	 */
	private $jwks_uri;

	/**
	 * The expected client ID (audience).
	 *
	 * @var string
	 */
	private $client_id;

	/**
	 * The expected issuer.
	 *
	 * @var string
	 */
	private $issuer;

	/**
	 * JWKS cache lifetime in seconds.
	 *
	 * @var int
	 */
	private $cache_ttl;

	/**
	 * Logger instance.
	 *
	 * @var OpenID_Connect_WP_Option_Logger
	 */
	private $logger;

	/**
	 * Constructor.
	 *
	 * @param string                          $jwks_uri  The JWKS endpoint URL.
	 * @param string                          $client_id The client ID for audience validation.
	 * @param string                          $issuer    The expected issuer.
	 * @param int                             $cache_ttl JWKS cache lifetime in seconds.
	 * @param OpenID_Connect_WP_Option_Logger $logger    Logger instance.
	 */
	public function __construct( $jwks_uri, $client_id, $issuer, $cache_ttl, $logger ) {
		$this->jwks_uri  = $jwks_uri;
		$this->client_id = $client_id;
		$this->issuer    = $issuer;
		// A blank or zero setting must not cache the keys forever, so fall back to an hour.
		$this->cache_ttl = (int) $cache_ttl > 0 ? (int) $cache_ttl : HOUR_IN_SECONDS;
		$this->logger    = $logger;
	}

	/**
	 * Fetch the JWKS from the IDP endpoint, with caching.
	 *
	 * @return array|WP_Error The key set, or WP_Error on failure.
	 */
	private function fetch_jwks() {
		$cache_key   = 'openid_connect_wp_jwks_' . md5( $this->jwks_uri );
		$cached_jwks = get_transient( $cache_key );

		if ( false !== $cached_jwks ) {
			return $cached_jwks;
		}

		// Same request filter as the other IDP calls, so the timeout, TLS and address-safety settings apply here too.
		$request  = apply_filters( 'openid-connect-wp-alter-request', array( 'timeout' => 10 ), 'get-jwks' );
		$response = wp_remote_get( $this->jwks_uri, $request );

		if ( is_wp_error( $response ) ) {
			$this->logger->log( $response, 'jwks-fetch-failed' );
			return new WP_Error(
				'jwks-fetch-failed',
				__( 'Failed to fetch JWKS from identity provider.', 'openid-connect-wp' ),
				$response
			);
		}

		$response_code = wp_remote_retrieve_response_code( $response );
		if ( 200 !== $response_code ) {
			$error = new WP_Error(
				'jwks-fetch-failed',
				sprintf(
					/* translators: %d is the HTTP response code */
					__( 'JWKS endpoint returned HTTP %d', 'openid-connect-wp' ),
					$response_code
				)
			);
			$this->logger->log( $error, 'jwks-fetch-failed' );
			return $error;
		}

		$jwks = json_decode( wp_remote_retrieve_body( $response ), true );

		if ( ! is_array( $jwks ) || empty( $jwks['keys'] ) || ! is_array( $jwks['keys'] ) ) {
			$error = new WP_Error(
				'jwks-invalid-format',
				__( 'Invalid JWKS format received from identity provider.', 'openid-connect-wp' )
			);
			$this->logger->log( $error, 'jwks-invalid-format' );
			return $error;
		}

		set_transient( $cache_key, $jwks, $this->cache_ttl );

		return $jwks;
	}

	/**
	 * Validate the claims of a verified JWT.
	 *
	 * @param object $decoded_jwt The decoded JWT payload.
	 *
	 * @return true|WP_Error
	 */
	private function validate_jwt_claims( $decoded_jwt ) {
		if ( empty( $decoded_jwt->sub ) ) {
			return new WP_Error( 'missing-sub', __( 'Token missing subject claim.', 'openid-connect-wp' ) );
		}

		if ( ! isset( $decoded_jwt->exp ) ) {
			return new WP_Error( 'missing-exp', __( 'Token missing expiration claim.', 'openid-connect-wp' ) );
		}

		if ( ! isset( $decoded_jwt->iat ) ) {
			return new WP_Error( 'missing-iat', __( 'Token missing issued at claim.', 'openid-connect-wp' ) );
		}

		if ( ! isset( $decoded_jwt->aud ) ) {
			return new WP_Error( 'missing-aud', __( 'Token missing audience claim.', 'openid-connect-wp' ) );
		}

		// The audience can be a string or a list.
		$audiences = is_array( $decoded_jwt->aud ) ? $decoded_jwt->aud : array( $decoded_jwt->aud );
		if ( ! in_array( $this->client_id, $audiences, true ) ) {
			return new WP_Error( 'invalid-aud', __( 'Token audience does not match client.', 'openid-connect-wp' ) );
		}

		if ( ! empty( $this->issuer ) ) {
			if ( ! isset( $decoded_jwt->iss ) ) {
				return new WP_Error( 'missing-iss', __( 'Token missing issuer claim.', 'openid-connect-wp' ) );
			}

			if ( ! is_string( $decoded_jwt->iss ) || rtrim( $decoded_jwt->iss, '/' ) !== rtrim( $this->issuer, '/' ) ) {
				$this->logger->log(
					sprintf(
						'Issuer mismatch. Expected "%s", received "%s". Set the Issuer setting (or OIDC_ISSUER) to the value the IDP puts in the iss claim.',
						$this->issuer,
						is_string( $decoded_jwt->iss ) ? $decoded_jwt->iss : gettype( $decoded_jwt->iss )
					),
					'issuer-mismatch'
				);
				return new WP_Error( 'invalid-iss', __( 'Token issuer does not match expected issuer.', 'openid-connect-wp' ) );
			}
		}

		return true;
	}

	/**
	 * Read the algorithm from the JWT header.
	 *
	 * @param string $id_token The JWT.
	 *
	 * @return string|null Null when there is no readable algorithm.
	 */
	private function get_jwt_header_alg( $id_token ) {
		$token_parts = explode( '.', $id_token );
		if ( count( $token_parts ) < 2 ) {
			return null;
		}

		$header = json_decode( JWT::urlsafeB64Decode( $token_parts[0] ), true );

		return is_array( $header ) && isset( $header['alg'] ) && is_string( $header['alg'] ) ? $header['alg'] : null;
	}

	/**
	 * Add an algorithm to JWKS keys that do not declare one.
	 *
	 * Some providers, such as Microsoft Entra ID, publish keys without "alg", which php-jwt requires.
	 * The algorithm is taken from the token header, but only if it is on the asymmetric allowlist.
	 *
	 * @param array  $jwks     The JWKS.
	 * @param string $id_token The JWT.
	 *
	 * @return array|WP_Error The JWKS, or WP_Error when a key needs an algorithm the token cannot supply.
	 */
	private function enrich_jwks_with_alg( $jwks, $id_token ) {
		$jwt_alg = $this->get_jwt_header_alg( $id_token );

		foreach ( $jwks['keys'] as $index => $key ) {
			if ( is_array( $key ) && ! isset( $key['alg'] ) ) {
				if ( ! in_array( $jwt_alg, self::ALLOWED_ALGORITHMS, true ) ) {
					return new WP_Error(
						'jwt-unsupported-alg',
						__( 'Token signature algorithm is not supported.', 'openid-connect-wp' )
					);
				}
				$jwks['keys'][ $index ]['alg'] = $jwt_alg;
			}
		}

		return $jwks;
	}

	/**
	 * Verify the signature of an id_token and validate its claims.
	 *
	 * @param string $id_token The JWT id_token.
	 *
	 * @return array|WP_Error The claims, or WP_Error on failure.
	 */
	public function validate_id_token( $id_token ) {
		if ( empty( $this->jwks_uri ) ) {
			$error = new WP_Error(
				'jwks-not-configured',
				__( 'JWKS URI not configured. JWT signature verification requires a JWKS endpoint.', 'openid-connect-wp' )
			);
			$this->logger->log( $error, 'jwks-not-configured' );
			return $error;
		}

		if ( ! is_string( $id_token ) ) {
			return new WP_Error( 'missing-identity-token', __( 'Missing identity token.', 'openid-connect-wp' ) );
		}

		$jwks = $this->fetch_jwks();
		if ( is_wp_error( $jwks ) ) {
			return $jwks;
		}

		$jwks = $this->enrich_jwks_with_alg( $jwks, $id_token );
		if ( is_wp_error( $jwks ) ) {
			$this->logger->log( $jwks, 'jwt-verification-failed' );
			return $jwks;
		}

		try {
			$keys = JWK::parseKeySet( $jwks );

			// php-jwt checks the signature plus exp, nbf and iat. Its leeway is global, so restore it afterwards.
			$previous_leeway = JWT::$leeway;
			JWT::$leeway     = max( (int) $previous_leeway, self::ALLOWED_CLOCK_SKEW );
			try {
				$decoded_jwt = JWT::decode( $id_token, $keys );
			} finally {
				JWT::$leeway = $previous_leeway;
			}
		} catch ( \Throwable $e ) {
			$error = new WP_Error(
				'jwt-verification-failed',
				sprintf(
					/* translators: %s is the error message */
					__( 'JWT verification failed: %s', 'openid-connect-wp' ),
					$e->getMessage()
				)
			);
			$this->logger->log( $error, 'jwt-verification-failed' );
			return $error;
		}

		$claims_valid = $this->validate_jwt_claims( $decoded_jwt );
		if ( is_wp_error( $claims_valid ) ) {
			$this->logger->log( $claims_valid, 'jwt-claims-invalid' );
			return $claims_valid;
		}

		// Convert the stdClass payload to an array, as the rest of the plugin expects.
		return json_decode( wp_json_encode( $decoded_jwt ), true );
	}
}
