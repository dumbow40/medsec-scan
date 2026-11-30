# medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.
require 'digest'
require 'openssl'

class PatientsController < ApplicationController
  # ruleid: medsec.rb.csrf-skip
  skip_before_action :verify_authenticity_token

  def index
    # ruleid: medsec.rb.sql-injection
    Patient.where("name = '#{params[:name]}'")
    # ok: medsec.rb.sql-injection
    Patient.where("name = ?", params[:name])
  end

  def create
    # ruleid: medsec.rb.mass-assignment
    Patient.create(params.permit!)
  end

  def go
    # ruleid: medsec.rb.open-redirect
    redirect_to params[:next]
  end

  def run(f)
    # ruleid: medsec.rb.os-command
    system("convert #{f}")
    # ok: medsec.rb.os-command
    system("convert", f)
  end

  def misc(data)
    # ruleid: medsec.rb.unsafe-deserialization
    Marshal.load(data)
    # ruleid: medsec.rb.weak-hash
    Digest::MD5.hexdigest(data)
    # ok: medsec.rb.weak-hash
    Digest::SHA256.hexdigest(data)
    # ruleid: medsec.rb.tls-verify-none
    http.verify_mode = OpenSSL::SSL::VERIFY_NONE
  end
end
