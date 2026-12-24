export const MAX_PACKAGE_PAGE_SIZE = 100;
export const MAX_PACKAGE_PAGE = 10000;
export const MAX_PACKAGE_SEARCH_LENGTH = 100;

export const escapeRegex = (value) => String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * Strict ownership check: bookings without an assigned manager are owned by nobody.
 */
export const isBookingOwnedByManager = (booking, managerId) => {
  if (!booking || !managerId || !booking.managerId) return false;
  return String(booking.managerId) === String(managerId);
};

const readQueryString = (value) => {
  if (typeof value === 'string') return value;
  if (typeof value === 'number') return String(value);
  return '';
};

export const parsePackageListParams = (query = {}) => {
  const parsedPage = Number.parseInt(readQueryString(query.page), 10);
  const parsedLimit = Number.parseInt(readQueryString(query.limit), 10);
  const page = Math.min(MAX_PACKAGE_PAGE, Math.max(1, Number.isFinite(parsedPage) ? parsedPage : 1));
  const limit = Math.min(MAX_PACKAGE_PAGE_SIZE, Math.max(1, Number.isFinite(parsedLimit) ? parsedLimit : 10));
  const search = readQueryString(query.search).trim().slice(0, MAX_PACKAGE_SEARCH_LENGTH);
  return { page, limit, search };
};
