<?php
/**
 * Plugin OIDC/oAuth client class.
 *
 * @package   OpenID_Connect_WP
 * @category  Authentication
 * @author    Jonathan Daggerhart <jonathan@daggerhart.com>
 * @copyright 2015-2020 daggerhart
 * @license   http://www.gnu.org/licenses/gpl-2.0.txt GPL-2.0+
 */

namespace F1OpenIDConnectWP;

use F1OpenIDConnectWP\OpenID_Connect_WP_Option_Logger;
use WP_Error;

/**
 * OpenID_Connect_WP_Client class.
 *
 * Plugin OIDC/oAuth client class.
 *
 * @package  OpenID_Connect_WP
 * @category Authentication
 */
class OpenID_Connect_WP_Client {

	/**
	 * The OIDC/oAuth client ID.
	 *
	 * @see OpenID_Connect_WP_Option_Settings::client_id
	 *
	 * @var string
	 */
	private $client_id;

	/**
	 * The OIDC/oAuth client secret.
	 *
	 * @see OpenID_Connect_WP_Option_Settings::client_secret
	 *
	 * @var string
	 */
	private $client_secret;

	/**
	 * The OIDC/oAuth scopes.
	 *
	 * @see OpenID_Connect_WP_Option_Settings::scope
	 *
	 * @var string
	 */
	private $scope;

	/**
	 * The OIDC/oAuth authorization endpoint URL.
	 *
	 * @see OpenID_Connect_WP_Option_Settings::endpoint_login
	 *
	 * @var string
	 */
	private $endpoint_login;

	/**
	 * The OIDC/oAuth User Information endpoint URL.
	 *
	 * @see OpenID_Connect_WP_Option_Settings::endpoint_userinfo
	 *
	 * @var string
	 */
	private $endpoint_userinfo;

	/**
	 * The OIDC/oAuth token validation endpoint URL.
	 *
	 * @see OpenID_Connect_WP_Option_Settings::endpoint_token
	 *
	 * @var string
	 */
	private $endpoint_token;

	/**
	 * The login flow "ajax" endpoint URI.
	 *
	 * @see OpenID_Connect_WP_Option_Settings::redirect_uri
	 *
	 * @var string
	 */
	private $redirect_uri;

	/**
	 * The specifically requested authentication contract at the IDP
	 *
	 * @see OpenID_Connect_WP_Option_Settings::acr_values
	 *
	 * @var string
	 */
	private $acr_values;

	/**
	 * The JWKS endpoint URL for ID token signature verification.
	 *
	 * @see OpenID_Connect_WP_Option_Settings::endpoint_jwks
	 *
	 * @var string
	 */
	private $endpoint_jwks;

	/**
	 * The issuer expected in the ID token.
	 *
	 * @see OpenID_Connect_WP_Option_Settings::issuer
	 *
	 * @var string
	 */
	private $issuer;

	/**
	 * The JWKS cache lifetime in seconds.
	 *
	 * @see OpenID_Connect_WP_Option_Settings::jwks_cache_ttl
	 *
	 * @var int
	 */
	private $jwks_cache_ttl;

	/**
	 * The state time limit. States are only valid for 3 minutes.
	 *
	 * @see OpenID_Connect_WP_Option_Settings::state_time_limit
	 *
	 * @var int
	 */
	private $state_time_limit = 180;

	/**
	 * The logger object instance.
	 *
	 * @var OpenID_Connect_WP_Option_Logger
	 */
	private $logger;

	/**
	 * Optional security features.
	 *
	 * Keys: 'login_csrf_mode' (off|log|enforce) and 'pkce' (bool). Everything is off when empty.
	 *
	 * @var array<string,mixed>
	 */
	private $options = array();

	/**
	 * Name of the cookie that ties a login attempt to the browser that started it.
	 *
	 * @var string
	 */
	const BROWSER_COOKIE = 'openid-connect-wp-browser';

	/**
	 * Client constructor.
	 *
	 * @param string                          $client_id         @see OpenID_Connect_WP_Option_Settings::client_id for description.
	 * @param string                          $client_secret     @see OpenID_Connect_WP_Option_Settings::client_secret for description.
	 * @param string                          $scope             @see OpenID_Connect_WP_Option_Settings::scope for description.
	 * @param string                          $endpoint_login    @see OpenID_Connect_WP_Option_Settings::endpoint_login for description.
	 * @param string                          $endpoint_userinfo @see OpenID_Connect_WP_Option_Settings::endpoint_userinfo for description.
	 * @param string                          $endpoint_token    @see OpenID_Connect_WP_Option_Settings::endpoint_token for description.
	 * @param string                          $redirect_uri      @see OpenID_Connect_WP_Option_Settings::redirect_uri for description.
	 * @param string                          $acr_values        @see OpenID_Connect_WP_Option_Settings::acr_values for description.
	 * @param string                          $endpoint_jwks     @see OpenID_Connect_WP_Option_Settings::endpoint_jwks for description.
	 * @param string                          $issuer            @see OpenID_Connect_WP_Option_Settings::issuer for description.
	 * @param int                             $jwks_cache_ttl    @see OpenID_Connect_WP_Option_Settings::jwks_cache_ttl for description.
	 * @param int                             $state_time_limit  @see OpenID_Connect_WP_Option_Settings::state_time_limit for description.
	 * @param OpenID_Connect_WP_Option_Logger $logger            The plugin logging object instance.
	 * @param array<string,mixed>             $options           Optional security features: 'login_csrf_mode' (off|log|enforce) and 'pkce' (bool).
	 */
	public function __construct( string $client_id, string $client_secret, string $scope, string $endpoint_login, string $endpoint_userinfo, string $endpoint_token, string $redirect_uri, string $acr_values, string $endpoint_jwks, string $issuer, int $jwks_cache_ttl, int $state_time_limit, OpenID_Connect_WP_Option_Logger $logger, array $options = array() ) {
		$this->options = $options;
		$this->client_id = $client_id;
		$this->client_secret = $client_secret;
		$this->scope = $scope;
		$this->endpoint_login = $endpoint_login;
		$this->endpoint_userinfo = $endpoint_userinfo;
		$this->endpoint_token = $endpoint_token;
		$this->redirect_uri = $redirect_uri;
		$this->acr_values = $acr_values;
		$this->endpoint_jwks = $endpoint_jwks;
		$this->issuer = $issuer;
		$this->jwks_cache_ttl = $jwks_cache_ttl;
		$this->state_time_limit = $state_time_limit;
		$this->logger = $logger;
	}

	/**
	 * Provides the configured Redirect URI supplied to the IDP.
	 *
	 * @return string
	 */
	public function get_redirect_uri() {
		return $this->redirect_uri;
	}

	/**
	 * Provide the configured IDP endpoint login URL.
	 *
	 * @return string
	 */
	public function get_endpoint_login_url() {
		return $this->endpoint_login;
	}

	/**
	 * Validate the request for login authentication
	 *
	 * @param array<string> $request The authentication request results.
	 *
	 * @return array<string>|\WP_Error
	 */
	public function validate_authentication_request( $request ) {
		// Look for an existing error of some kind.
		if ( isset( $request['error'] ) ) {
			return new \WP_Error( 'unknown-error', 'An unknown error occurred.', $request );
		}

		// Make sure we have a legitimate authentication code and valid state.
		if ( ! isset( $request['code'] ) ) {
			return new \WP_Error( 'no-code', 'No authentication code present in the request.', $request );
		}

		// Check the client request state.
		if ( ! isset( $request['state'] ) ) {
			do_action( 'openid-connect-wp-no-state-provided' );
			return new \WP_Error( 'missing-state', __( 'Missing state.', 'openid-connect-wp' ), $request );
		}

		if ( ! $this->check_state( $request['state'] ) ) {
			return new \WP_Error( 'invalid-state', __( 'Invalid state.', 'openid-connect-wp' ), $request );
		}

		$binding = $this->check_state_binding( $request['state'] );
		if ( is_wp_error( $binding ) ) {
			return $binding;
		}

		return $request;
	}

	/**
	 * Get the authorization code from the request
	 *
	 * @param array<string>|\WP_Error $request The authentication request results.
	 *
	 * @return string|\WP_Error
	 */
	public function get_authentication_code( $request ) {
		if ( ! isset( $request['code'] ) ) {
			return new \WP_Error( 'missing-authentication-code', __( 'Missing authentication code.', 'openid-connect-wp' ), $request );
		}

		return $request['code'];
	}

	/**
	 * Using the authorization_code, request an authentication token from the IDP.
	 *
	 * @param string|\WP_Error $code  The authorization code.
	 * @param string           $state The state of this login, used to find the PKCE code verifier.
	 *
	 * @return array<mixed>|\WP_Error
	 */
	public function request_authentication_token( $code, $state = '' ) {

		// Add Host header - required for when the openid-connect endpoint is behind a reverse-proxy.
		$parsed_url = parse_url( $this->endpoint_token );
		$host = $parsed_url['host'];

		$request = array(
			'body' => array(
				'code'          => $code,
				'client_id'     => $this->client_id,
				'client_secret' => $this->client_secret,
				'redirect_uri'  => $this->redirect_uri,
				'grant_type'    => 'authorization_code',
				'scope'         => $this->scope,
			),
			'headers' => array( 'Host' => $host ),
		);

		if ( ! empty( $this->acr_values ) ) {
			$request['body'] += array( 'acr_values' => $this->acr_values );
		}

		// Prove to the IDP that this request comes from the client that started the login.
		if ( $this->is_pkce_enabled() ) {
			$state_data = $this->get_state_data( $state );
			if ( ! empty( $state_data['code_verifier'] ) ) {
				$request['body']['code_verifier'] = $state_data['code_verifier'];
			}
		}

		// Allow modifications to the request.
		$request = apply_filters( 'openid-connect-wp-alter-request', $request, 'get-authentication-token' );

		// Call the server and ask for a token.
		$start_time = microtime( true );
		$response   = wp_remote_post( $this->endpoint_token, $request );
		$end_time   = microtime( true );
		$this->logger->log( $this->endpoint_token, 'request_authentication_token', $end_time - $start_time );

		if ( is_wp_error( $response ) ) {
			$response->add( 'request_authentication_token', __( 'Request for authentication token failed.', 'openid-connect-wp' ) );
		}

		return $response;
	}

	/**
	 * Using the refresh token, request new tokens from the idp
	 *
	 * @param string $refresh_token The refresh token previously obtained from token response.
	 *
	 * @return array|\WP_Error
	 */
	public function request_new_tokens( $refresh_token ) {
		$request = array(
			'body' => array(
				'refresh_token' => $refresh_token,
				'client_id'     => $this->client_id,
				'client_secret' => $this->client_secret,
				'grant_type'    => 'refresh_token',
			),
		);

		// Allow modifications to the request.
		$request = apply_filters( 'openid-connect-wp-alter-request', $request, 'refresh-token' );

		// Call the server and ask for new tokens.
		$start_time = microtime( true );
		$response   = wp_remote_post( $this->endpoint_token, $request );
		$end_time   = microtime( true );
		$this->logger->log( $this->endpoint_token, 'request_new_tokens', $end_time - $start_time );

		if ( is_wp_error( $response ) ) {
			$response->add( 'refresh_token', __( 'Refresh token failed.', 'openid-connect-wp' ) );
		}

		return $response;
	}

	/**
	 * Extract and decode the token body of a token response
	 *
	 * @param array<mixed>|\WP_Error $token_result The token response.
	 *
	 * @return array<mixed>|\WP_Error|null
	 */
	public function get_token_response( $token_result ) {
		if ( ! isset( $token_result['body'] ) ) {
			return new \WP_Error( 'missing-token-body', __( 'Missing token body.', 'openid-connect-wp' ), $token_result );
		}

		// Extract the token response from token.
		$token_response = json_decode( $token_result['body'], true );

		// Check that the token response body was able to be parsed.
		if ( is_null( $token_response ) ) {
			return new \WP_Error( 'invalid-token', __( 'Invalid token.', 'openid-connect-wp' ), $token_result );
		}

		if ( isset( $token_response['error'] ) ) {
			$error = $token_response['error'];
			$error_description = $error;
			if ( isset( $token_response['error_description'] ) ) {
				$error_description = $token_response['error_description'];
			}
			return new \WP_Error( $error, $error_description, $token_result );
		}

		return $token_response;
	}

	/**
	 * Exchange an access_token for a user_claim from the userinfo endpoint
	 *
	 * @param string $access_token The access token supplied from authentication user claim.
	 *
	 * @return array|\WP_Error
	 */
	public function request_userinfo( $access_token ) {
		// Allow modifications to the request.
		$request = apply_filters( 'openid-connect-wp-alter-request', array(), 'get-userinfo' );

		/*
		 * Section 5.3.1 of the spec recommends sending the access token using the authorization header
		 * a filter may or may not have already added headers - make sure they exist then add the token.
		 */
		if ( ! array_key_exists( 'headers', $request ) || ! is_array( $request['headers'] ) ) {
			$request['headers'] = array();
		}

		$request['headers']['Authorization'] = 'Bearer ' . $access_token;

		// Add Host header - required for when the openid-connect endpoint is behind a reverse-proxy.
		$parsed_url = parse_url( $this->endpoint_userinfo );
		$host = $parsed_url['host'];

		if ( ! empty( $parsed_url['port'] ) ) {
			$host .= ":{$parsed_url['port']}";
		}

		$request['headers']['Host'] = $host;

		// Attempt the request including the access token in the query string for backwards compatibility.
		$start_time = microtime( true );
		$response   = wp_remote_post( $this->endpoint_userinfo, $request );
		$end_time   = microtime( true );
		$this->logger->log( $this->endpoint_userinfo, 'request_userinfo', $end_time - $start_time );

		if ( is_wp_error( $response ) ) {
			$response->add( 'request_userinfo', __( 'Request for userinfo failed.', 'openid-connect-wp' ) );
		}

		return $response;
	}

	/**
	 * Generate a new state, save it as a transient, and return the state hash.
	 *
	 * @param string $redirect_to The redirect URL to be used after IDP authentication.
	 *
	 * @return string
	 */
	public function new_state( $redirect_to ) {
		// New state with cryptographically secure random bytes.
		$state      = bin2hex( random_bytes( 16 ) );
		$state_data = array(
			'redirect_to' => $redirect_to,
		);

		if ( 'off' !== $this->get_csrf_mode() ) {
			$this->ensure_browser_cookie();
			$browser_token = $this->get_browser_token();
			if ( '' !== $browser_token ) {
				$state_data['browser'] = hash( 'sha256', $browser_token );
			}
			$state_data['nonce'] = bin2hex( random_bytes( 16 ) );
		}

		if ( $this->is_pkce_enabled() ) {
			$state_data['code_verifier'] = $this->base64url_encode( random_bytes( 32 ) );
		}

		set_transient( 'openid-connect-wp-state--' . $state, array( $state => $state_data ), $this->state_time_limit );

		return $state;
	}

	/**
	 * Get the login CSRF protection mode.
	 *
	 * @return string One of 'off', 'log' (record problems but let the login continue) or 'enforce'.
	 */
	public function get_csrf_mode() {
		$mode = isset( $this->options['login_csrf_mode'] ) ? $this->options['login_csrf_mode'] : 'off';

		return in_array( $mode, array( 'log', 'enforce' ), true ) ? $mode : 'off';
	}

	/**
	 * Whether PKCE is enabled.
	 *
	 * @return bool
	 */
	public function is_pkce_enabled() {
		return ! empty( $this->options['pkce'] );
	}

	/**
	 * Base64url encode without padding, as PKCE requires.
	 *
	 * @param string $value The raw value.
	 *
	 * @return string
	 */
	private function base64url_encode( $value ) {
		return rtrim( strtr( base64_encode( $value ), '+/', '-_' ), '=' );
	}

	/**
	 * Get the data stored with a state.
	 *
	 * @param string $state The state hash.
	 *
	 * @return array<string,mixed> Empty when the state is unknown or expired.
	 */
	public function get_state_data( $state ) {
		if ( ! is_string( $state ) || '' === $state ) {
			return array();
		}

		$stored = get_transient( 'openid-connect-wp-state--' . $state );

		return ( is_array( $stored ) && isset( $stored[ $state ] ) && is_array( $stored[ $state ] ) ) ? $stored[ $state ] : array();
	}

	/**
	 * Get the browser token from the cookie, or an empty string.
	 *
	 * @return string
	 */
	private function get_browser_token() {
		$token = isset( $_COOKIE[ self::BROWSER_COOKIE ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::BROWSER_COOKIE ] ) ) : '';

		return 1 === preg_match( '/^[a-f0-9]{32}$/', $token ) ? $token : '';
	}

	/**
	 * Give this browser a cookie that ties login attempts to it.
	 *
	 * Does nothing when the protection is off, the browser already has the cookie, or output has
	 * already started (headers can no longer be sent).
	 *
	 * @return void
	 */
	public function ensure_browser_cookie() {
		if ( 'off' === $this->get_csrf_mode() || '' !== $this->get_browser_token() || headers_sent() ) {
			return;
		}

		$token = bin2hex( random_bytes( 16 ) );

		// SameSite=Lax is required: the IDP sends the browser back with a cross-site redirect.
		setcookie(
			self::BROWSER_COOKIE,
			$token,
			array(
				'expires'  => time() + HOUR_IN_SECONDS,
				'path'     => '/',
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);

		// Make it readable for the rest of this request.
		$_COOKIE[ self::BROWSER_COOKIE ] = $token;
	}

	/**
	 * Check that the browser returning from the IDP is the one that started the login.
	 *
	 * @param string $state The state hash.
	 *
	 * @return true|\WP_Error An error only in 'enforce' mode. In 'log' mode a mismatch is recorded and the login continues.
	 */
	public function check_state_binding( $state ) {
		$mode = $this->get_csrf_mode();
		if ( 'off' === $mode ) {
			return true;
		}

		$state_data    = $this->get_state_data( $state );
		$stored        = isset( $state_data['browser'] ) && is_string( $state_data['browser'] ) ? $state_data['browser'] : '';
		$browser_token = $this->get_browser_token();

		if ( '' !== $stored && '' !== $browser_token && hash_equals( $stored, hash( 'sha256', $browser_token ) ) ) {
			return true;
		}

		$this->logger->log( 'The browser returning from the IDP is not the one that started the login (' . ( '' === $stored ? 'no binding stored with the state' : ( '' === $browser_token ? 'browser cookie missing' : 'browser cookie differs' ) ) . ').', 'state-binding-mismatch' );

		if ( 'enforce' === $mode ) {
			return new \WP_Error( 'state-binding-mismatch', __( 'Your login could not be verified. Please try again.', 'openid-connect-wp' ) );
		}

		return true;
	}

	/**
	 * Check the nonce in the id_token against the one sent with this login.
	 *
	 * Only checked when the id_token signature is verified (a JWKS endpoint is set), since an
	 * unverified token cannot be relied on to carry it.
	 *
	 * @param string $state          The state hash.
	 * @param mixed  $id_token_claim The id_token claims.
	 *
	 * @return true|\WP_Error An error only in 'enforce' mode.
	 */
	public function validate_nonce( $state, $id_token_claim ) {
		$mode = $this->get_csrf_mode();
		if ( 'off' === $mode || empty( $this->endpoint_jwks ) ) {
			return true;
		}

		$state_data = $this->get_state_data( $state );
		$expected   = isset( $state_data['nonce'] ) && is_string( $state_data['nonce'] ) ? $state_data['nonce'] : '';
		$received   = is_array( $id_token_claim ) && isset( $id_token_claim['nonce'] ) && is_string( $id_token_claim['nonce'] ) ? $id_token_claim['nonce'] : '';

		if ( '' !== $expected && '' !== $received && hash_equals( $expected, $received ) ) {
			return true;
		}

		$this->logger->log( 'The nonce in the id_token does not match the one sent with the login request.', 'nonce-mismatch' );

		if ( 'enforce' === $mode ) {
			return new \WP_Error( 'nonce-mismatch', __( 'Your login could not be verified. Please try again.', 'openid-connect-wp' ) );
		}

		return true;
	}

	/**
	 * Extra query parameters for the authentication request: nonce and PKCE challenge.
	 *
	 * @param string $state The state hash returned by new_state().
	 *
	 * @return array<string,string>
	 */
	public function get_auth_request_params( $state ) {
		$state_data = $this->get_state_data( $state );
		$params     = array();

		if ( ! empty( $state_data['nonce'] ) ) {
			$params['nonce'] = $state_data['nonce'];
		}

		if ( ! empty( $state_data['code_verifier'] ) ) {
			$params['code_challenge']        = $this->base64url_encode( hash( 'sha256', $state_data['code_verifier'], true ) );
			$params['code_challenge_method'] = 'S256';
		}

		return $params;
	}

	/**
	 * Make a state single-use. Only done when the login CSRF protection is enforced.
	 *
	 * @param string $state The state hash.
	 *
	 * @return void
	 */
	public function consume_state( $state ) {
		if ( 'enforce' === $this->get_csrf_mode() && is_string( $state ) && '' !== $state ) {
			delete_transient( 'openid-connect-wp-state--' . $state );
		}
	}

	/**
	 * Check the existence of a given state transient.
	 *
	 * @param string $state The state hash to validate.
	 *
	 * @return bool
	 */
	public function check_state( $state ) {

		$state_found = true;

		if ( ! get_option( '_transient_openid-connect-wp-state--' . $state ) ) {
			do_action( 'openid-connect-wp-state-not-found', $state );
			$state_found = false;
		}

		$valid = get_transient( 'openid-connect-wp-state--' . $state );

		if ( ! $valid && $state_found ) {
			do_action( 'openid-connect-wp-state-expired', $state );
		}

		return boolval( $valid );
	}

	/**
	 * Get the authorization state from the request
	 *
	 * @param array<string>|\WP_Error $request The authentication request results.
	 *
	 * @return string|\WP_Error
	 */
	public function get_authentication_state( $request ) {
		if ( ! isset( $request['state'] ) ) {
			return new \WP_Error( 'missing-authentication-state', __( 'Missing authentication state.', 'openid-connect-wp' ), $request );
		}

		return $request['state'];
	}

	/**
	 * Ensure that the token meets basic requirements.
	 *
	 * @param array $token_response The token response.
	 *
	 * @return bool|\WP_Error
	 */
	public function validate_token_response( $token_response ) {
		/*
		 * Ensure 2 specific items exist with the token response in order
		 * to proceed with confidence:  id_token and token_type == 'Bearer'
		 */
		if ( ! isset( $token_response['id_token'] ) ||
			 ! isset( $token_response['token_type'] ) || strcasecmp( $token_response['token_type'], 'Bearer' )
		) {
			return new \WP_Error( 'invalid-token-response', 'Invalid token response', $token_response );
		}

		return true;
	}

	/**
	 * Extract the id_token_claim from the token_response.
	 *
	 * When a JWKS endpoint is configured, the id_token signature and claims are verified against it.
	 * Otherwise the claim is decoded without verification, exactly as before.
	 *
	 * @param array $token_response The token response.
	 *
	 * @return array|\WP_Error
	 */
	public function get_id_token_claim( $token_response ) {
		// Validate there is an id_token.
		if ( ! isset( $token_response['id_token'] ) ) {
			return new \WP_Error( 'no-identity-token', __( 'No identity token.', 'openid-connect-wp' ), $token_response );
		}

		// Verify the signature when a JWKS endpoint is configured.
		if ( ! empty( $this->endpoint_jwks ) ) {
			if ( ! class_exists( 'Firebase\JWT\JWT' ) ) {
				// Fail closed: a configured JWKS must never fall back to unverified decoding.
				$this->logger->log( 'The firebase/php-jwt library is not installed, so the id_token cannot be verified.', 'jwt-library-missing' );
				return new \WP_Error( 'jwt-library-missing', __( 'JWT verification library is not available.', 'openid-connect-wp' ), $token_response );
			}

			$jwt_validator = new OpenID_Connect_WP_JWT_Validator(
				$this->endpoint_jwks,
				$this->client_id,
				$this->get_expected_issuer(),
				$this->jwks_cache_ttl,
				$this->logger
			);

			$id_token_claim = $jwt_validator->validate_id_token( $token_response['id_token'] );

			if ( is_wp_error( $id_token_claim ) ) {
				$this->logger->log( $id_token_claim, 'jwt-validation-failed' );
			}

			return $id_token_claim;
		}

		// Break apart the id_token in the response for decoding.
		$tmp = explode( '.', $token_response['id_token'] );

		if ( ! isset( $tmp[1] ) ) {
			return new \WP_Error( 'missing-identity-token', __( 'Missing identity token.', 'openid-connect-wp' ), $token_response );
		}

		// Extract the id_token's claims from the token.
		$id_token_claim = json_decode(
			base64_decode(
				str_replace( // Because token is encoded in base64 URL (and not just base64).
					array( '-', '_' ),
					array( '+', '/' ),
					$tmp[1]
				)
			),
			true
		);

		return $id_token_claim;
	}

	/**
	 * Get the issuer to expect when verifying the id_token signature.
	 *
	 * Uses the configured issuer. When none is set, falls back to the scheme and host of the login
	 * endpoint, which suits most providers but not those with a path in the issuer (set the Issuer
	 * setting for those).
	 *
	 * @return string
	 */
	private function get_expected_issuer() {
		if ( ! empty( $this->issuer ) ) {
			return $this->issuer;
		}

		$parsed = wp_parse_url( $this->endpoint_login );
		if ( empty( $parsed['scheme'] ) || empty( $parsed['host'] ) ) {
			return '';
		}

		return $parsed['scheme'] . '://' . $parsed['host'] . ( isset( $parsed['port'] ) ? ':' . $parsed['port'] : '' );
	}

	/**
	 * Ensure the id_token_claim contains the required values.
	 *
	 * @param array $id_token_claim The ID token claim.
	 *
	 * @return bool|\WP_Error
	 */
	public function validate_id_token_claim( $id_token_claim ) {
		if ( ! is_array( $id_token_claim ) ) {
			return new \WP_Error( 'bad-id-token-claim', __( 'Bad ID token claim.', 'openid-connect-wp' ), $id_token_claim );
		}

		// Validate the identification data and it's value.
		if ( ! isset( $id_token_claim['sub'] ) || empty( $id_token_claim['sub'] ) ) {
			return new \WP_Error( 'no-subject-identity', __( 'No subject identity.', 'openid-connect-wp' ), $id_token_claim );
		}

		// Validate acr values when the option is set in the configuration.
		if ( ! empty( $this->acr_values ) && isset( $id_token_claim['acr'] ) ) {
			if ( $this->acr_values != $id_token_claim['acr'] ) {
				return new \WP_Error( 'no-match-acr', __( 'No matching acr values.', 'openid-connect-wp' ), $id_token_claim );
			}
		}

		return true;
	}

	/**
	 * Attempt to exchange the access_token for a user_claim.
	 *
	 * @param array $token_response The token response.
	 *
	 * @return array|\WP_Error|null
	 */
	public function get_user_claim( $token_response ) {
		// Send a userinfo request to get user claim.
		$user_claim_result = $this->request_userinfo( $token_response['access_token'] );

		// Make sure we didn't get an error, and that the response body exists.
		if ( is_wp_error( $user_claim_result ) || ! isset( $user_claim_result['body'] ) ) {
			return new \WP_Error( 'bad-claim', __( 'Bad user claim.', 'openid-connect-wp' ), $user_claim_result );
		}

		$user_claim = json_decode( $user_claim_result['body'], true );

		return $user_claim;
	}

	/**
	 * Make sure the user_claim has all required values, and that the subject
	 * identity matches of the id_token matches that of the user_claim.
	 *
	 * @param array $user_claim     The authenticated user claim.
	 * @param array $id_token_claim The ID token claim.
	 *
	 * @return bool|\WP_Error
	 */
	public function validate_user_claim( $user_claim, $id_token_claim ) {
		// Validate the user claim.
		if ( ! is_array( $user_claim ) ) {
			return new \WP_Error( 'invalid-user-claim', __( 'Invalid user claim.', 'openid-connect-wp' ), $user_claim );
		}

		// Allow for errors from the IDP.
		if ( isset( $user_claim['error'] ) ) {
			$message = __( 'Error from the IDP.', 'openid-connect-wp' );
			if ( ! empty( $user_claim['error_description'] ) ) {
				$message = $user_claim['error_description'];
			}
			return new \WP_Error( 'invalid-user-claim-' . $user_claim['error'], $message, $user_claim );
		}

		// Make sure the id_token sub equals the user_claim sub, according to spec.
		$id_token_sub = $this->get_sub_as_string( $id_token_claim );
		if ( '' === $id_token_sub || $id_token_sub !== $this->get_sub_as_string( $user_claim ) ) {
			return new \WP_Error( 'incorrect-user-claim', __( 'Incorrect user claim.', 'openid-connect-wp' ), func_get_args() );
		}

		// Allow for other plugins to alter the login success.
		$login_user = apply_filters( 'openid-connect-wp-user-login-test', true, $user_claim );

		if ( ! $login_user ) {
			return new \WP_Error( 'unauthorized', __( 'Unauthorized access.', 'openid-connect-wp' ), $login_user );
		}

		return true;
	}

	/**
	 * Retrieve the subject identity from the id_token.
	 *
	 * @param array $id_token_claim The ID token claim.
	 *
	 * @return mixed
	 */
	public function get_subject_identity( $id_token_claim ) {
		return $id_token_claim['sub'];
	}

	/**
	 * Get the sub claim as a string.
	 *
	 * Some IDPs send a numeric sub as an integer in one response and a string in another.
	 * Any other type counts as missing.
	 *
	 * @param mixed $claim The claim set.
	 *
	 * @return string The sub, or an empty string if it is missing or not a string or integer.
	 */
	private function get_sub_as_string( $claim ) {
		if ( ! is_array( $claim ) || ! isset( $claim['sub'] ) ) {
			return '';
		}

		if ( is_int( $claim['sub'] ) ) {
			return (string) $claim['sub'];
		}

		return is_string( $claim['sub'] ) ? $claim['sub'] : '';
	}
}
