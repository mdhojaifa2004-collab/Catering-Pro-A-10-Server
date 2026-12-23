const AMOUNT_TOLERANCE = 0.01;

const normalizeStatus = (value) => String(value || '').trim().toLowerCase();

/**
 * Resolve the payable amount from the immutable booking snapshot.
 * The package's current price must never be consulted for an existing booking.
 */
export const resolveBookingPayableAmount = (booking) => {
  const guestCount = Number(booking?.guestCount);
  const pricePerPerson = Number(booking?.pricePerPerson);
  const recordedTotal = Number(booking?.totalAmount);

  if (!Number.isInteger(guestCount) || guestCount <= 0) {
    return { ok: false, reason: 'invalid_guest_count' };
  }
  if (!Number.isFinite(pricePerPerson) || pricePerPerson <= 0) {
    return { ok: false, reason: 'invalid_price_per_person' };
  }
  if (!Number.isFinite(recordedTotal) || recordedTotal <= 0) {
    return { ok: false, reason: 'invalid_total_amount' };
  }

  const amount = Number((pricePerPerson * guestCount).toFixed(2));
  if (!Number.isFinite(amount) || amount <= 0) {
    return { ok: false, reason: 'invalid_calculated_amount' };
  }
  if (Math.abs(amount - recordedTotal) > AMOUNT_TOLERANCE) {
    return { ok: false, reason: 'booking_amount_mismatch' };
  }

  return { ok: true, amount };
};

export const normalizeGatewayStatus = (value) => String(value || '').trim().toUpperCase();

/**
 * SSLCommerz transaction-query responses have appeared as a single object or
 * wrapped in `data` by different SDK/API versions. Normalize both shapes.
 */
export const extractGatewayTransactionRecord = (payload, tranId) => {
  const wantedTranId = String(tranId || '').trim();
  if (!payload || typeof payload !== 'object' || !wantedTranId) return null;

  let records = [];
  if (Array.isArray(payload)) {
    records = payload;
  } else if (Array.isArray(payload.data)) {
    records = payload.data;
  } else if (payload.data && typeof payload.data === 'object') {
    records = [payload.data];
  } else if (payload.tran_id) {
    records = [payload];
  }

  return records.find((record) => String(record?.tran_id || '').trim() === wantedTranId) || null;
};

export const gatewayRecordMatchesPayment = ({ record, txn, bookingId, payableAmount, storeId }) => {
  if (!record || typeof record !== 'object' || !txn) return false;

  const localTranId = String(txn.transactionId || '').trim();
  const recordTranId = String(record.tran_id || '').trim();
  if (!localTranId || !recordTranId || recordTranId !== localTranId) return false;

  const expectedBookingId = String(bookingId || txn.bookingId || '').trim();
  if (!expectedBookingId || String(txn.bookingId || '').trim() !== expectedBookingId) return false;

  // Transaction-query responses may omit custom values, but if present they must match.
  const recordBookingId = String(record.value_a || '').trim();
  if (recordBookingId && recordBookingId !== expectedBookingId) return false;

  const recordTxnRef = String(record.value_b || '').trim();
  if (recordTxnRef && recordTxnRef !== localTranId) return false;

  const expectedAmount = Number(payableAmount);
  const gatewayAmount = Number(record.amount);
  if (!Number.isFinite(expectedAmount) || !Number.isFinite(gatewayAmount)) return false;
  if (Math.abs(expectedAmount - gatewayAmount) > AMOUNT_TOLERANCE) return false;

  if (String(record.currency || '').trim().toUpperCase() !== 'BDT') return false;

  const recordStoreId = String(record.store_id || '').trim();
  if (recordStoreId && storeId && recordStoreId !== String(storeId).trim()) return false;

  return true;
};

/**
 * Verify a success/IPN validation response against the local transaction and booking.
 */
export const validationMatchesTransaction = (validation, txn, bookingId) => {
  if (!validation || !txn) return false;

  const localTranId = String(txn.transactionId || '').trim();
  const gatewayTranId = String(validation.tran_id || '').trim();
  if (!localTranId || !gatewayTranId || gatewayTranId !== localTranId) return false;

  const expectedBookingId = String(bookingId || txn.bookingId || '').trim();
  if (!expectedBookingId || String(txn.bookingId || '').trim() !== expectedBookingId) return false;

  const validationBookingId = String(validation.value_a || '').trim();
  if (!validationBookingId || validationBookingId !== expectedBookingId) return false;

  const validationTxnRef = String(validation.value_b || '').trim();
  if (validationTxnRef && validationTxnRef !== localTranId) return false;

  const expectedAmount = Number(txn.amount);
  const validatedAmount = Number(validation.amount);
  if (!Number.isFinite(expectedAmount) || !Number.isFinite(validatedAmount)) return false;
  if (Math.abs(expectedAmount - validatedAmount) > AMOUNT_TOLERANCE) return false;

  const currency = String(validation.currency || 'BDT').trim().toUpperCase();
  if (currency !== 'BDT') return false;

  return true;
};

/**
 * Decide whether a fail/cancel callback is safe to apply. Only a pending
 * transaction with a gateway-verified terminal failure state may transition.
 */
export const evaluateFailedOrCancelledPayment = ({
  kind,
  txn,
  booking,
  bookingId,
  gatewayRecord,
  storeId,
}) => {
  if (!['fail', 'cancel'].includes(kind)) {
    return { verified: false, reason: 'invalid_kind' };
  }
  if (!txn || !booking) {
    return { verified: false, reason: 'missing_record' };
  }

  const expectedBookingId = String(bookingId || '').trim();
  if (!expectedBookingId || String(txn.bookingId || '').trim() !== expectedBookingId) {
    return { verified: false, reason: 'booking_mismatch' };
  }

  const txnStatus = normalizeStatus(txn.status);
  const bookingPaymentStatus = normalizeStatus(booking.paymentStatus);
  if (txnStatus === 'successful' || bookingPaymentStatus === 'paid') {
    return { verified: false, reason: 'already_completed' };
  }
  if (txnStatus !== 'pending') {
    return { verified: false, reason: 'not_pending' };
  }

  const payable = resolveBookingPayableAmount(booking);
  if (!payable.ok) {
    return { verified: false, reason: payable.reason };
  }

  const txnAmount = Number(txn.amount);
  if (!Number.isFinite(txnAmount) || Math.abs(txnAmount - payable.amount) > AMOUNT_TOLERANCE) {
    return { verified: false, reason: 'transaction_amount_mismatch' };
  }

  if (!gatewayRecordMatchesPayment({
    record: gatewayRecord,
    txn,
    bookingId: expectedBookingId,
    payableAmount: payable.amount,
    storeId,
  })) {
    return { verified: false, reason: 'gateway_mismatch' };
  }

  const gatewayStatus = normalizeGatewayStatus(gatewayRecord.status);
  const allowedStatuses = kind === 'cancel'
    ? ['CANCELLED']
    : ['FAILED', 'UNATTEMPTED', 'EXPIRED', 'BLOCKED'];

  if (!allowedStatuses.includes(gatewayStatus)) {
    return { verified: false, reason: 'gateway_status_not_terminal_failure', gatewayStatus };
  }

  return { verified: true, amount: payable.amount, gatewayStatus };
};
