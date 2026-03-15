import { logger } from '@librechat/data-schemas';
import { getSignedCookies } from '@aws-sdk/cloudfront-signer';
import type { Response } from 'express';
import { getCloudFrontConfig } from '~/cdn/cloudfront';

const DEFAULT_COOKIE_EXPIRY = 1800;

/**
 * Clears CloudFront signed cookies from the response.
 * Should be called during logout to revoke CDN access.
 */
export function clearCloudFrontCookies(res: Response): void {
  const config = getCloudFrontConfig();
  if (!config?.cookieDomain || config.imageSigning !== 'cookies') {
    return;
  }
  const options = { domain: config.cookieDomain, path: '/' };
  res.clearCookie('CloudFront-Policy', options);
  res.clearCookie('CloudFront-Signature', options);
  res.clearCookie('CloudFront-Key-Pair-Id', options);
}

/**
 * Sets CloudFront signed cookies on the response for CDN access.
 * Returns true if cookies were set, false if CloudFront cookies are not enabled.
 */
export function setCloudFrontCookies(res: Response): boolean {
  const config = getCloudFrontConfig();
  if (
    !config ||
    config.imageSigning !== 'cookies' ||
    !config.privateKey ||
    !config.keyPairId ||
    !config.cookieDomain
  ) {
    return false;
  }

  try {
    const cookieExpiry = config.cookieExpiry ?? DEFAULT_COOKIE_EXPIRY;
    const expiresAtMs = Date.now() + cookieExpiry * 1000;
    const expiresAt = new Date(expiresAtMs);
    const expiresAtEpoch = Math.floor(expiresAtMs / 1000);

    const resourceUrl = `${config.domain.replace(/\/$/, '')}/*`;

    const policy = JSON.stringify({
      Statement: [
        {
          Resource: resourceUrl,
          Condition: {
            DateLessThan: {
              'AWS:EpochTime': expiresAtEpoch,
            },
          },
        },
      ],
    });

    const signedCookies = getSignedCookies({
      keyPairId: config.keyPairId,
      privateKey: config.privateKey,
      policy,
    });

    const cookieOptions = {
      expires: expiresAt,
      httpOnly: true,
      secure: true,
      sameSite: 'none' as const,
      domain: config.cookieDomain,
    };

    for (const [name, value] of Object.entries(signedCookies)) {
      res.cookie(name, value, cookieOptions);
    }

    return true;
  } catch (error) {
    logger.warn('[setCloudFrontCookies] Failed to generate signed cookies:', error);
    return false;
  }
}
