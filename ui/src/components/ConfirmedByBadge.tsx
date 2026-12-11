import React from 'react';

export const ConfirmedByBadge: React.FC<{ by: 'operator' | 'ai' }> = ({ by }) => (
  <span className="brand-badge">{by === 'ai' ? 'Xác nhận bởi AI' : 'Xác nhận bởi người vận hành'}</span>
);
