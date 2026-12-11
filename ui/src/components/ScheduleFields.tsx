import React from 'react';
import { CalendarClock } from 'lucide-react';
import type { AppError } from '../api/types';
import { InlineFieldError } from './ErrorDisplay';
import type { ScheduleFormValues } from '../utils/campaignValidation';

interface ScheduleFieldsProps {
  idPrefix: string;
  values: ScheduleFormValues;
  onChange: (patch: Partial<ScheduleFormValues>) => void;
  clientErrors: Record<string, string>;
  serverErrors?: Record<string, AppError | undefined>;
  disabled?: boolean;
}

const WEEKDAY_OPTIONS: { value: number; label: string }[] = [
  { value: 1, label: 'T2' },
  { value: 2, label: 'T3' },
  { value: 3, label: 'T4' },
  { value: 4, label: 'T5' },
  { value: 5, label: 'T6' },
  { value: 6, label: 'T7' },
  { value: 7, label: 'CN' },
];

export const ScheduleFields: React.FC<ScheduleFieldsProps> = ({
  idPrefix,
  values,
  onChange,
  clientErrors,
  serverErrors = {},
  disabled = false,
}) => {
  const toggleDay = (day: number) => {
    const exists = values.scheduleDaysOfWeek.includes(day);
    const next = exists
      ? values.scheduleDaysOfWeek.filter((d) => d !== day)
      : [...values.scheduleDaysOfWeek, day].sort((a, b) => a - b);
    onChange({ scheduleDaysOfWeek: next });
  };

  return (
    <div>
      <div className="form-grid-2">
        <div className="form-field">
          <label className="form-label" htmlFor={`${idPrefix}-schedule-kind`}>
            <CalendarClock size={13} style={{ display: 'inline', verticalAlign: '-2px', marginRight: 4 }} />
            Lịch chạy định kỳ (schedule)
          </label>
          <select
            id={`${idPrefix}-schedule-kind`}
            className="form-select"
            value={values.scheduleKind}
            disabled={disabled}
            onChange={(e) =>
              onChange({ scheduleKind: e.target.value as ScheduleFormValues['scheduleKind'] })
            }
          >
            <option value="none">Không đặt lịch (chỉ chạy thủ công)</option>
            <option value="interval">Theo chu kỳ phút (interval)</option>
            <option value="daily">Hàng ngày (daily)</option>
            <option value="weekly">Hàng tuần (weekly)</option>
          </select>
        </div>

        {values.scheduleKind !== 'none' && (
          <div className="form-field">
            <label className="form-label" htmlFor={`${idPrefix}-schedule-tz`}>
              Múi giờ (timezone)
            </label>
            <input
              id={`${idPrefix}-schedule-tz`}
              type="text"
              className="form-input mono"
              value={values.scheduleTimezone}
              disabled={disabled}
              placeholder="Asia/Ho_Chi_Minh"
              aria-invalid={Boolean(clientErrors.scheduleTimezone || serverErrors.scheduleTimezone)}
              onChange={(e) => onChange({ scheduleTimezone: e.target.value })}
            />
            <InlineFieldError
              clientError={clientErrors.scheduleTimezone}
              serverError={serverErrors.scheduleTimezone}
            />
          </div>
        )}
      </div>

      {values.scheduleKind === 'interval' && (
        <div className="form-field">
          <label className="form-label" htmlFor={`${idPrefix}-schedule-every`}>
            Chu kỳ lặp — phút (15–10.080) *
          </label>
          <input
            id={`${idPrefix}-schedule-every`}
            type="number"
            min={15}
            max={10080}
            step={1}
            className="form-input tabular"
            value={values.scheduleEveryMinutes}
            disabled={disabled}
            aria-invalid={Boolean(
              clientErrors.scheduleEveryMinutes || serverErrors.scheduleEveryMinutes
            )}
            onChange={(e) => onChange({ scheduleEveryMinutes: e.target.value })}
          />
          <InlineFieldError
            clientError={clientErrors.scheduleEveryMinutes}
            serverError={serverErrors.scheduleEveryMinutes}
          />
        </div>
      )}

      {(values.scheduleKind === 'daily' || values.scheduleKind === 'weekly') && (
        <div className="form-field">
          <label className="form-label" htmlFor={`${idPrefix}-schedule-at`}>
            Giờ chạy (HH:MM, 24h) *
          </label>
          <input
            id={`${idPrefix}-schedule-at`}
            type="time"
            className="form-input tabular"
            value={values.scheduleAt}
            disabled={disabled}
            aria-invalid={Boolean(clientErrors.scheduleAt || serverErrors.scheduleAt)}
            onChange={(e) => onChange({ scheduleAt: e.target.value })}
          />
          <InlineFieldError clientError={clientErrors.scheduleAt} serverError={serverErrors.scheduleAt} />
        </div>
      )}

      {values.scheduleKind === 'weekly' && (
        <div className="form-field">
          <span className="form-label">Các ngày trong tuần (days_of_week) *</span>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 4 }}>
            {WEEKDAY_OPTIONS.map((opt) => {
              const selected = values.scheduleDaysOfWeek.includes(opt.value);
              return (
                <button
                  key={opt.value}
                  type="button"
                  disabled={disabled}
                  onClick={() => toggleDay(opt.value)}
                  className={`btn btn-sm ${selected ? 'btn-primary' : ''}`}
                  aria-pressed={selected}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>
          <InlineFieldError
            clientError={clientErrors.scheduleDaysOfWeek}
            serverError={serverErrors.scheduleDaysOfWeek}
          />
        </div>
      )}
    </div>
  );
};
